#!/usr/bin/env python3
"""每日安全扫描：OSV 依赖门禁、增量 git/Actions 日志与 artifact 的 gitleaks 扫描。

安全约束：gitleaks 始终 --redact=100；脚本解析 raw report 后立即删除，日志与输出只含
file/commit/rule_id 和计数，不输出命中值、secret、URL 或 ops_alert 凭证。
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

API = "https://api.github.com"
STATE_PATH = "security-scan-state.json"
# Durable offline copy of the reviewed final state-branch checkpoint. Only its
# validated progress fields were copied from Git blob f02bd4f2bd565aa9ce5b812c64014d510885377b
# at 9cfcae3143c8a8981e7d61f501007f6e3e34fc2b. Neither ref nor API lookup is needed.
DURABLE_CHECKPOINT_PATH = ".github/security-scan-fallback.json"
DURABLE_CHECKPOINT_DIGEST = "6c268cdf1cb162034d33e9b8675ac3b7465cdb86c2f6e057a5ec1fd67f81f28f"
STATE_WORKFLOW = ".github/workflows/security-scan.yml"
STATE_ARTIFACT = "ma-hono-security-scan-checkpoint-v1"
STATE_BYTES_MAX = 512 * 1024
BASELINE_PATH = ".github/security-scan-baseline.json"
USER_AGENT = "repo-security-scan/1.0"
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ID_LABEL_RE = re.compile(r"(?i)\b(?:[a-z0-9]+_)*(?:client|database|namespace|account|tenant|user|resource|version|workflow|run|kv)(?:_[a-z0-9]+)*_id\b")
DIGEST_RE = re.compile(r"(?i)\bkey\s+(?:sha-256|sha-1|md5)\s+digest\s*:")
EXPECTED_NO_LOG_CONCLUSIONS = {"startup_failure", "action_required", "skipped", "stale"}


class ScanError(RuntimeError):
    pass


class DownloadGone(ScanError):
    pass


class CorruptCheckpoint(ScanError):
    """A downloaded checkpoint is provably unusable; recovery must rescan."""


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_now() -> str:
    return utcnow().isoformat(timespec="seconds").replace("+00:00", "Z")


def run_quiet(argv: list[str], cwd: Path | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, cwd=cwd, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as error:
        raise ScanError(f"command-timeout-{timeout}") from error


def git_output(root: Path, *args: str) -> str:
    proc = run_quiet(["git", *args], cwd=root)
    if proc.returncode != 0:
        raise ScanError(f"git-exit-{proc.returncode}")
    return proc.stdout.decode().strip()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def request(token: str, url: str, timeout: int = 45) -> tuple[int, dict[str, str], bytes]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as error:
        try:
            payload = error.read()
        except Exception:
            payload = b""
        return error.code, dict(error.headers), payload
    except (OSError, urllib.error.URLError, TimeoutError) as error:
        raise ScanError(f"github-api-{type(error).__name__}") from error


def api_json(token: str, url: str) -> dict:
    status, _headers, payload = request(token, url)
    if status != 200:
        raise ScanError(f"github-api-http-{status}")
    try:
        return json.loads(payload.decode())
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ScanError("github-api-invalid-json") from error


def download_zip(token: str, api_url: str, dest: Path) -> None:
    status, headers, payload = request(token, api_url, timeout=60)
    if status in (404, 410):
        raise DownloadGone(f"download-gone-{status}")
    if status == 200:
        dest.write_bytes(payload)
        return
    if status not in (302, 303, 307, 308):
        raise ScanError(f"download-http-{status}")
    location = headers.get("Location") or headers.get("location")
    if not location:
        raise ScanError("download-missing-redirect")
    # 第二跳不带 Authorization，避免把 GitHub token 转发到 artifact 存储域。
    req = urllib.request.Request(location, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=300) as resp, dest.open("wb") as out:
            shutil.copyfileobj(resp, out, 1024 * 1024)
    except (OSError, urllib.error.URLError, TimeoutError) as error:
        raise ScanError(f"artifact-download-{type(error).__name__}") from error


def load_baseline(root: Path) -> dict:
    path = root / BASELINE_PATH
    if not path.exists():
        raise ScanError("checkpoint-baseline-missing")
    return checkpoint_from_bytes(path.read_bytes())


def compact_checkpoint(state: dict) -> dict:
    """Allow only progress fields in the public checkpoint, never scan data."""
    def number(value: object) -> int:
        if type(value) is not int or not 0 <= value < 2**63:
            raise ScanError("checkpoint-unsafe-number")
        return value

    try:
        sha = state["git"]["head_sha"]
        if number(state["version"]) != 1 or not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ScanError("checkpoint-schema-invalid")
        saved = {"version": 1, "git": {"head_sha": sha}}
        for kind in ("runs", "artifacts"):
            section = state[kind]
            saved[kind] = {"cursor_id": number(section["cursor_id"])}
            for key in ("retry_ids", "permanent_gap_ids"):
                if not isinstance(section[key], list):
                    raise ScanError("checkpoint-schema-invalid")
                saved[kind][key] = sorted({number(item) for item in section[key]})
        if "open_reviews" in state:
            saved["open_reviews"] = checked_pending(state["open_reviews"])
        return saved
    except (TypeError, KeyError) as error:
        raise ScanError("checkpoint-schema-invalid") from error


def checkpoint_from_bytes(content: bytes) -> dict:
    if len(content) > STATE_BYTES_MAX:
        raise ScanError("checkpoint-size-invalid")
    try:
        return compact_checkpoint(json.loads(content))
    except (ValueError, UnicodeError) as error:
        raise ScanError("checkpoint-json-invalid") from error


def check_checkpoint_ancestor(root: Path, state: dict) -> dict:
    if run_quiet(["git", "merge-base", "--is-ancestor", state["git"]["head_sha"], "HEAD"], cwd=root).returncode:
        raise ScanError("checkpoint-head-not-ancestor")
    return state


def read_durable_checkpoint(root: Path) -> dict:
    try:
        with (root / DURABLE_CHECKPOINT_PATH).open("rb") as checkpoint:
            raw = checkpoint.read(STATE_BYTES_MAX + 1)
    except OSError as error:
        raise ScanError("checkpoint-durable-unreadable") from error
    if len(raw) > STATE_BYTES_MAX or hashlib.sha256(raw).hexdigest() != DURABLE_CHECKPOINT_DIGEST:
        raise ScanError("checkpoint-durable-digest-mismatch")
    return check_checkpoint_ancestor(root, checkpoint_from_bytes(raw))


def read_checkpoint_artifact(token: str, repo: str, current_run: int) -> dict | None:
    path = f"{API}/repos/{repo}/actions"
    payload = api_json(token, f"{path}/workflows/security-scan.yml/runs?branch=main&status=completed&per_page=12")
    runs = payload.get("workflow_runs")
    if not isinstance(runs, list) or any(not isinstance(run, dict) or type(run.get("id")) is not int for run in runs):
        raise ScanError("checkpoint-runs-invalid")
    for run in sorted(runs, key=lambda row: row["id"], reverse=True):
        rid = run["id"]
        owner = run.get("head_repository") or {}
        owner_name = owner.get("full_name") if isinstance(owner, dict) else None
        if (rid <= 0 or rid == current_run or run.get("status") != "completed"
                or run.get("head_branch") != "main" or run.get("event") not in {"schedule", "workflow_dispatch", "push"}
                or not isinstance(owner_name, str) or owner_name.lower() != repo.lower()
                or run.get("path") not in {STATE_WORKFLOW, STATE_WORKFLOW + "@main",
                                           STATE_WORKFLOW + "@refs/heads/main"}):
            continue
        attempt = run.get("run_attempt")
        if type(attempt) is not int or attempt <= 0:
            raise ScanError("checkpoint-run-attempt-invalid")
        name = f"{STATE_ARTIFACT}-{attempt}"
        result = api_json(token, f"{path}/runs/{rid}/artifacts?name={name}&per_page=10")
        artifacts = result.get("artifacts")
        if not isinstance(artifacts, list) or any(not isinstance(item, dict) for item in artifacts):
            raise ScanError("checkpoint-artifacts-invalid")
        matches = [item for item in artifacts if item.get("name") == name]
        if not matches:
            continue
        if len(matches) != 1:
            raise ScanError("checkpoint-artifact-ambiguous")
        item = matches[0]
        aid, size = item.get("id"), item.get("size_in_bytes")
        # A permanently gone checkpoint is not an empty scan. Try an earlier
        # trusted checkpoint or scan conservatively from the audited Git base.
        if item.get("expired") is True:
            continue
        if (item.get("expired") is not False or type(aid) is not int or aid <= 0
                or type(size) is not int or not 0 < size <= STATE_BYTES_MAX):
            raise ScanError("checkpoint-artifact-metadata-invalid")
        with tempfile.TemporaryDirectory(prefix="security-checkpoint-") as tmp:
            packed = Path(tmp) / "state.zip"
            try:
                download_zip(token, f"{path}/artifacts/{aid}/zip", packed)
            except DownloadGone:
                continue
            if not 0 < packed.stat().st_size <= STATE_BYTES_MAX:
                raise CorruptCheckpoint("checkpoint-size-invalid")
            check_digest = item.get("digest")
            if check_digest is not None and (not isinstance(check_digest, str)
                                             or not re.fullmatch(r"sha256:[0-9a-f]{64}", check_digest)):
                raise ScanError("checkpoint-artifact-digest-metadata-invalid")
            if check_digest and check_digest != "sha256:" + hashlib.sha256(packed.read_bytes()).hexdigest():
                raise CorruptCheckpoint("checkpoint-artifact-digest-mismatch")
            try:
                with zipfile.ZipFile(packed) as archive:
                    members = archive.infolist()
                    if len(members) != 1 or members[0].filename != STATE_PATH or not 0 < members[0].file_size <= STATE_BYTES_MAX:
                        raise CorruptCheckpoint("checkpoint-archive-layout-invalid")
                    raw_state = archive.read(members[0])
                    try:
                        return checkpoint_from_bytes(raw_state)
                    except ScanError as error:
                        raise CorruptCheckpoint(str(error)) from error
            except CorruptCheckpoint:
                raise
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, zlib.error) as error:
                raise CorruptCheckpoint("checkpoint-archive-read-failed") from error
            except OSError as error:
                raise ScanError("checkpoint-archive-unreadable") from error
    return None


def load_actions_checkpoint(token: str, repo: str, root: Path, current_run: int) -> tuple[dict, str, str | None]:
    # Verify the checked-in recovery point even when the rolling artifact wins.
    durable = read_durable_checkpoint(root)
    print("security-scan durable checkpoint verified")
    problem = None
    try:
        state = read_checkpoint_artifact(token, repo, current_run)
        if state is not None:
            for scope in ("runs", "artifacts"):
                if (state[scope]["cursor_id"] < durable[scope]["cursor_id"]
                        or not set(durable[scope]["permanent_gap_ids"]).issubset(state[scope]["permanent_gap_ids"])):
                    raise ScanError("checkpoint-artifact-precedes-durable")
            return check_checkpoint_ancestor(root, state), "artifact", None
    except CorruptCheckpoint as error:
        problem = f"verified-corrupt:{error}"
    except ScanError as error:
        problem = str(error)
    return durable, "durable", problem


def save_local_checkpoint(state: dict, state_file: Path) -> None:
    encoded = (json.dumps(compact_checkpoint(state), sort_keys=True) + "\n").encode()
    if len(encoded) > STATE_BYTES_MAX:
        raise ScanError("checkpoint-size-invalid")
    state_file.parent.mkdir(parents=True, exist_ok=True)
    # A successful save leaves one complete file for the workflow to publish.
    with tempfile.NamedTemporaryFile(dir=state_file.parent, delete=False) as tmp:
        tmp.write(encoded)
    os.replace(tmp.name, state_file)


def save_actions_checkpoint(token: str, repo: str, root: Path, previous: dict, state: dict, output: Path) -> bool:
    normalized = compact_checkpoint(state)
    for scope in ("runs", "artifacts"):
        if (normalized[scope]["cursor_id"] < previous[scope]["cursor_id"]
                or not set(previous[scope]["permanent_gap_ids"]).issubset(normalized[scope]["permanent_gap_ids"])):
            raise ScanError("checkpoint-cursor-regression")
    head = git_output(root, "rev-parse", "HEAD")
    # A queued/re-run workflow for an older main must never take ownership
    # of the production checkpoint. Keep the newer artifact untouched.
    live = api_json(token, f"{API}/repos/{repo}/git/ref/heads/main")["object"]["sha"]
    if head != live or normalized["git"]["head_sha"] != head:
        return False
    save_local_checkpoint(normalized, output)
    return True


def run_gitleaks(gitleaks: str, argv: list[str], report: Path, timeout: int = 1800) -> list[dict]:
    cmd = [gitleaks, *argv, "--redact=100", "--no-banner", "--no-color", "--log-level", "error",
           "--report-format", "json", "--report-path", str(report)]
    proc = run_quiet(cmd, timeout=timeout)
    if proc.returncode not in (0, 1):
        raise ScanError(f"gitleaks-exit-{proc.returncode}")
    try:
        if not report.exists() or not report.read_text(encoding="utf-8").strip():
            return []
        rows = json.loads(report.read_text(encoding="utf-8"))
        return rows if isinstance(rows, list) else []
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ScanError("gitleaks-report-invalid") from error
    finally:
        try:
            report.unlink(missing_ok=True)
        except OSError:
            pass


def suppress_finding(row: dict) -> bool:
    """只抑制人工确认的公开值/本地 fixture/摘要/标识符形态。

    `--redact=100` 下 report 不含 secret 原值，因此这里只允许基于 rule、文件类型和
    变量名等公共上下文抑制；任何需要查看疑似值才能判断的情况都宁可告警。
    """
    match = str(row.get("Match") or "")
    file_name = str(row.get("File") or "")
    if "PUBLIC_PADDLE_CLIENT_TOKEN" in match:
        return True
    if "claim_access_token" in match and ("127.0.0.1" in match or "localhost" in match):
        return True
    if DIGEST_RE.search(match):
        return True
    if ID_LABEL_RE.search(match):
        return True
    # Sourcegraph 宽规则会误中图片附件的 40-hex 内容哈希文件名；仅限图片路径。
    if row.get("RuleID") == "sourcegraph-access-token" and re.search(r"\.(?:png|jpg|jpeg|webp|gif)(?:\b|$)", file_name, re.I):
        return True
    return False


def public_finding(row: dict, fallback_commit: str) -> dict:
    commit = str(row.get("Commit") or fallback_commit or "unknown")
    file_name = str(row.get("File") or "unknown")
    file_name = re.sub(r"^.*?(?=input\.zip!)", "", file_name)
    return {**({"line": row["StartLine"]} if type(row.get("StartLine")) is int else {}), "file": file_name[:500], "commit": commit[:80], "rule_id": str(row.get("RuleID") or "unknown")[:120]}


# Exact, reviewed Git findings introduced by #107: the public D1 migration
# phase is written once in the ZIP rule and twice in synthetic ZIP tests.
# The commit/path/line/hash exception never scans elsewhere or matches a prefix.
PUBLIC_DEPLOY_PHASE_GIT_COMMIT = "f0b7fc64d05960130f103ca9cf9e631ea8f55712"
PUBLIC_DEPLOY_PHASE_GIT_LINES = {
    ("scripts/security-scan.py", 374): "6f5960f075c4a1ddf5ece7a8503b2e9b247884872b4355f84b634986e46499dc",
    ("scripts/security-scan.test.py", 195): "6cd95a5a4024b08b888fd0b21022ed4a9c6100f3f9611675328495b7327f5d3c",
    ("scripts/security-scan.test.py", 251): "7e864cd492da5c9db13ea2badd70d840c36b912ab1b9776e619bc696e4e47412",
}


def approved_git_phase_literal(row: dict, root: Path) -> bool:
    if row.get("RuleID") != "generic-api-key" or row.get("Commit") != PUBLIC_DEPLOY_PHASE_GIT_COMMIT:
        return False
    path, line = row.get("File"), row.get("StartLine")
    if not isinstance(path, str) or type(line) is not int or row.get("EndLine") != line:
        return False
    expected = PUBLIC_DEPLOY_PHASE_GIT_LINES.get((path, line))
    if expected is None:
        return False
    try:
        obj = run_quiet(["git", "show", f"{PUBLIC_DEPLOY_PHASE_GIT_COMMIT}:{path}"],
                        cwd=root, timeout=3)
    except (ScanError, OSError):
        return False
    if obj.returncode != 0 or len(obj.stdout) > 1_048_576:
        return False
    lines = obj.stdout.split(b"\n")
    return 0 < line <= len(lines) and hashlib.sha256(lines[line - 1]).hexdigest() == expected


def approved_test_input(row: dict, root: Path) -> bool:
    commit = "ee5921019deebe5cb962801afd9436ac65383334"
    path = "tests/admin/service-principals.test.ts"
    if (row.get("RuleID") != "generic-api-key" or row.get("Commit") != commit
            or row.get("File") != path or row.get("StartLine") != 590 or row.get("EndLine") != 590):
        return False
    obj = run_quiet(["git", "show", f"{commit}:{path}"], cwd=root, timeout=3)
    lines = obj.stdout.splitlines()
    return obj.returncode == 0 and len(lines) >= 590 and hashlib.sha256(lines[589]).hexdigest() == (
        "9149728b870af3d3e49cbd1d299bac4be398ddae101c7a9c39e2b842bb596305")


def scan_git(root: Path, gitleaks: str, state: dict, work: Path, deadline: float) -> tuple[list[dict], dict]:
    head = git_output(root, "rev-parse", "HEAD")
    git_state = dict(state.get("git") or {})
    previous = str(git_state.get("head_sha") or "")
    if not previous:
        # 无 baseline 时只把当前 HEAD 作为新基线；一次性历史基线由人工审计或初始化任务完成。
        return [], {"head_sha": head, "commits": 0}
    if previous == head:
        return [], {"head_sha": head, "commits": 0}
    proc = run_quiet(["git", "merge-base", "--is-ancestor", previous, head], cwd=root)
    if proc.returncode != 0:
        raise ScanError("git-range-not-ancestor")
    count_text = git_output(root, "rev-list", "--count", f"{previous}..{head}")
    count = int(count_text or "0")
    if count == 0:
        return [], {"head_sha": head, "commits": 0}
    rows = run_gitleaks(gitleaks, ["git", f"--log-opts={previous}..{head}", str(root)], work / "git-report.json", timeout=max(1, min(1800, int(deadline - time.monotonic()))))
    findings = [public_finding(row, head) for row in rows
                if not suppress_finding(row) and not approved_git_phase_literal(row, root) and not approved_test_input(row, root)]
    return findings, {"head_sha": head, "commits": count}



# Gitleaks' generic rule interpreted the public deploy phase enum as a key.
# Only the complete, fixed log line in the trusted Deploy production job's
# two archive views qualifies; future variants and unrecognized shapes report.
DEPLOY_RUN_LOG_MEMBER = re.compile(r"(?:^|/)input\.zip!(0_deploy\.txt|deploy/4_Deploy\.txt)\Z")
PUBLIC_W5_D1_PHASE = re.compile(
    rb"20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}Z "
    rb"ma_auth_deploy stage=w5_d1_migrate status=applied\r?"
)
DEPLOY_LOG_MEMBER_LIMIT = 1_048_576


def finite_deploy_log_allowlist(archive: Path, rows: list[dict]) -> set[int]:
    candidates: dict[str, list[tuple[int, int]]] = {}
    for index, row in enumerate(rows):
        if row.get("RuleID") != "generic-api-key":
            continue
        member = DEPLOY_RUN_LOG_MEMBER.search(str(row.get("File") or ""))
        line = row.get("StartLine")
        if not member or type(line) is not int or line < 1 or row.get("EndLine") != line:
            continue
        candidates.setdefault(member[1], []).append((index, line))
    if not candidates:
        return set()

    suppressed: set[int] = set()
    try:
        with zipfile.ZipFile(archive) as zipped:
            for member, matches in candidates.items():
                entries = [entry for entry in zipped.infolist() if entry.filename == member]
                if len(entries) != 1 or entries[0].file_size > DEPLOY_LOG_MEMBER_LIMIT:
                    continue
                with zipped.open(entries[0]) as obj:
                    data = obj.read(DEPLOY_LOG_MEMBER_LIMIT + 1)
                if len(data) > DEPLOY_LOG_MEMBER_LIMIT:
                    continue
                lines = data.split(b"\n")
                for index, line in matches:
                    if line <= len(lines) and PUBLIC_W5_D1_PHASE.fullmatch(lines[line - 1]):
                        suppressed.add(index)
    except (OSError, EOFError, RuntimeError, NotImplementedError, zipfile.BadZipFile):
        # Inconclusive archive evidence keeps all findings; no raw data logged.
        return set()
    return suppressed


def is_main_deploy_log(run: dict, repo: str) -> bool:
    return (
        run.get("path") in {".github/workflows/deploy.yml", ".github/workflows/deploy.yml@main",
                            ".github/workflows/deploy.yml@refs/heads/main"}
        and run.get("head_branch") == "main"
        and run.get("event") in {"push", "workflow_dispatch"}
        and (run.get("head_repository") or {}).get("full_name") == repo
    )


def scan_zip(
    gitleaks: str, zip_path: Path, fallback_commit: str, work: Path, deadline: float, *,
    main_deploy_log: bool = False,
) -> list[dict]:
    scan_dir = work / "scan-input"
    scan_dir.mkdir()
    stable = scan_dir / "input.zip"
    shutil.move(str(zip_path), stable)
    rows = run_gitleaks(gitleaks, ["dir", "--max-archive-depth", "3", str(scan_dir)], work / "dir-report.json", timeout=max(1, min(1800, int(deadline - time.monotonic()))))
    benign = finite_deploy_log_allowlist(stable, rows) if main_deploy_log else set()
    return [public_finding(row, fallback_commit) for index, row in enumerate(rows)
            if index not in benign and not suppress_finding(row)]


def list_new_runs(token: str, repo: str, cursor_id: int) -> list[dict]:
    out = []
    complete = False
    for page in range(1, 11):
        query = urllib.parse.urlencode({"per_page": 100, "page": page})
        payload = api_json(token, f"{API}/repos/{repo}/actions/runs?{query}")
        runs = payload.get("workflow_runs") or []
        stop = False
        for run in runs:
            if int(run.get("id") or 0) > cursor_id:
                out.append(run)
            else:
                stop = True
        if stop or len(runs) < 100:
            complete = True
            break
    if not complete:
        raise ScanError("run-cursor-not-reached")
    return sorted(out, key=lambda item: int(item.get("id") or 0))


def list_new_artifacts(token: str, repo: str, cursor_id: int) -> list[dict]:
    out = []
    complete = False
    for page in range(1, 21):
        query = urllib.parse.urlencode({"per_page": 100, "page": page})
        payload = api_json(token, f"{API}/repos/{repo}/actions/artifacts?{query}")
        artifacts = payload.get("artifacts") or []
        stop = False
        for artifact in artifacts:
            artifact_id = int(artifact.get("id") or 0)
            if artifact_id > cursor_id:
                # expired 元数据也保留给 process_artifacts 记录为永久缺口；不能在这里静默丢弃。
                out.append(artifact)
            else:
                # cursor 对应的 artifact 之后可能过期；过期只表示不下载，不代表分页边界失效。
                stop = True
        if stop or len(artifacts) < 100:
            complete = True
            break
    if not complete:
        raise ScanError("artifact-cursor-not-reached")
    # 先扫最快过期的，避免短 retention artifact 在扫描前消失。
    return sorted(out, key=lambda item: (str(item.get("expires_at") or "9999"), int(item.get("id") or 0)))


def retry_entries(section: dict) -> list[int]:
    values = []
    for raw in section.get("retry_ids") or []:
        try:
            values.append(int(raw))
        except (TypeError, ValueError):
            pass
    return sorted(set(values))[:1000]


def process_runs(token: str, repo: str, gitleaks: str, state: dict, root_tmp: Path, deadline: float) -> tuple[list[dict], list[str], dict]:
    section = dict(state.get("runs") or {})
    cursor = int(section.get("cursor_id") or 0)
    permanent = {int(x) for x in section.get("permanent_gap_ids") or [] if str(x).isdigit()}
    retries = set(retry_entries(section))
    findings: list[dict] = []
    errors: list[str] = []
    try:
        runs = list_new_runs(token, repo, cursor)
    except ScanError as error:
        return [], [f"run-list:{error}"], section
    by_id = {int(run.get("id") or 0): run for run in runs}
    for rid in sorted(retries):
        if rid in by_id:
            continue
        # retry id 可能已经被更高 id 的 cursor 越过；按 run id 重新取实时元数据。
        # 不能用合成 completed 元数据，否则进行中的 run 会被部分日志误判为已扫。
        try:
            by_id[rid] = api_json(token, f"{API}/repos/{repo}/actions/runs/{rid}")
        except ScanError as error:
            errors.append(f"run-metadata:{error}")
    # 先把这个窗口全部放入 retry，成功后才移除：受控超时/中断不会越过 cursor 丢扫。
    retries.update(by_id)
    scanned_max = cursor
    for index, (rid, run) in enumerate(sorted(by_id.items()), 1):
        if time.monotonic() > deadline:
            errors.append("run-scan-deadline")
            break
        if rid in permanent:
            retries.discard(rid)
            continue
        if str(run.get("status") or "") not in {"completed", "success"}:
            # 进行中的 run 可能只能提供部分日志；必须等 completed 后扫完整日志。
            retries.add(rid)
            continue
        item_tmp = root_tmp / f"run-{rid}"
        item_tmp.mkdir()
        zip_path = item_tmp / "runlogs.zip"
        try:
            download_zip(token, f"{API}/repos/{repo}/actions/runs/{rid}/logs", zip_path)
            found = scan_zip(
                gitleaks, zip_path, str(run.get("head_sha") or "unknown"), item_tmp, deadline,
                main_deploy_log=is_main_deploy_log(run, repo),
            )
            findings.extend(dict(row, run=rid) for row in found)
            retries.discard(rid)
            scanned_max = max(scanned_max, rid)
        except DownloadGone:
            conclusion = str(run.get("conclusion") or "")
            status = str(run.get("status") or "")
            retries.discard(rid)
            scanned_max = max(scanned_max, rid)
            if status not in {"completed", "success"}:
                # 进行中的 run 稍后会有日志；不能因为 cursor 越过而永久漏扫。
                retries.add(rid)
                continue
            if conclusion in EXPECTED_NO_LOG_CONCLUSIONS:
                continue
            permanent.add(rid)
            errors.append("run-log-expired")
        except ScanError as error:
            retries.add(rid)
            errors.append(f"run-log:{error}")
    section.update({"cursor_id": scanned_max, "retry_ids": sorted(retries), "permanent_gap_ids": sorted(permanent), "scanned_count": int(section.get("scanned_count") or 0) + len(by_id) - len(retries)})
    return findings, errors, section


def process_artifacts(token: str, repo: str, gitleaks: str, state: dict, root_tmp: Path, deadline: float) -> tuple[list[dict], list[str], dict]:
    section = dict(state.get("artifacts") or {})
    cursor = int(section.get("cursor_id") or 0)
    permanent = {int(x) for x in section.get("permanent_gap_ids") or [] if str(x).isdigit()}
    retries = set(retry_entries(section))
    findings: list[dict] = []
    errors: list[str] = []
    try:
        artifacts = list_new_artifacts(token, repo, cursor)
    except ScanError as error:
        return [], [f"artifact-list:{error}"], section
    by_id = {int(artifact.get("id") or 0): artifact for artifact in artifacts}
    for aid in sorted(retries):
        by_id.setdefault(aid, {"id": aid, "workflow_run": {}, "expires_at": ""})
    # 同 runs：未处理窗口先按 retry 记账，避免按 expires_at 优先扫描时低 id 被高 id cursor 越过。
    retries.update(by_id)
    scanned_max = cursor
    for aid, artifact in sorted(by_id.items(), key=lambda pair: (str(pair[1].get("expires_at") or "9999"), pair[0])):
        if time.monotonic() > deadline:
            errors.append("artifact-scan-deadline")
            break
        if aid in permanent:
            retries.discard(aid)
            continue
        if artifact.get("expired"):
            retries.discard(aid)
            scanned_max = max(scanned_max, aid)
            permanent.add(aid)
            errors.append("artifact-expired")
            continue
        item_tmp = root_tmp / f"artifact-{aid}"
        item_tmp.mkdir()
        zip_path = item_tmp / "artifact.zip"
        run_info = artifact.get("workflow_run") or {}
        commit = str(run_info.get("head_sha") or "unknown")
        try:
            download_zip(token, f"{API}/repos/{repo}/actions/artifacts/{aid}/zip", zip_path)
            found = scan_zip(gitleaks, zip_path, commit, item_tmp, deadline)
            findings.extend(dict(row, run=run_info.get("id"), artifact=aid) for row in found)
            retries.discard(aid)
            scanned_max = max(scanned_max, aid)
        except DownloadGone:
            retries.discard(aid)
            scanned_max = max(scanned_max, aid)
            permanent.add(aid)
            errors.append("artifact-expired")
        except ScanError as error:
            retries.add(aid)
            errors.append(f"artifact:{error}")
    section.update({"cursor_id": scanned_max, "retry_ids": sorted(retries), "permanent_gap_ids": sorted(permanent), "scanned_count": int(section.get("scanned_count") or 0) + len(by_id) - len(retries)})
    return findings, errors, section


def run_dependency_gate(command: str, cwd: Path) -> str | None:
    if not command:
        return None
    try:
        proc = subprocess.run(command, cwd=cwd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900)
    except subprocess.TimeoutExpired:
        return "dependency-gate-timeout"
    if proc.returncode == 0:
        return None
    # 依赖门禁脚本只输出漏洞 id/包名/CVSS；保留该 stdout 让告警可执行。
    # stderr 不转发，避免把下载/运行时噪声或环境细节带进公开 Actions 日志。
    stdout = proc.stdout.decode("utf-8", "replace").strip()
    if stdout:
        print(stdout[-4000:])
    return f"dependency-gate-exit-{proc.returncode}"


def rpc_request(url: str, headers: dict[str, str], method: str, params: object) -> object:
    body = json.dumps({"id": 1, "method": method, "params": params}, ensure_ascii=False).encode()
    req = urllib.request.Request(url.rstrip("/") + "/rpc", data=body, method="POST", headers={
        "Content-Type": "application/json", "Accept": "application/json", **headers,
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode())
    except urllib.error.HTTPError as error:
        raise ScanError(f"ops-alert-http-{error.code}") from error
    except (OSError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        raise ScanError(f"ops-alert-{type(error).__name__}") from error
    if payload.get("error"):
        raise ScanError("ops-alert-rpc-denied")
    return payload.get("result")


def checked_pending(items: dict) -> dict:
    if not isinstance(items, dict):
        raise ScanError("review-state-invalid")
    for key, value in items.items():
        if not (re.fullmatch(r"[a-f0-9]{32}", key) and isinstance(value, list) and len(value) == 2
                and all(isinstance(x, str) for x in value)
                and re.fullmatch(r"[\w.-]{1,75}", value[0], re.ASCII)
                and re.fullmatch(r"(?:[0-9a-f]{40}|run-[0-9]{1,20}|unknown)", value[1])):
            raise ScanError("review-state-invalid")
    return dict(items)


def reconcile_reviews(root: Path, state: dict, findings: list[dict]) -> list[dict]:
    pending = checked_pending(state.get("open_reviews", {}))
    path = root / ".github/security-scan-reviews.json"
    reviews = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if not isinstance(reviews, dict) or any(not re.fullmatch(r"[0-9a-f]{32}", key)
            or value not in ("fixed", "false-positive", "revoked") for key, value in reviews.items()):
        raise ScanError("review-decisions-invalid")
    for row in findings:
        info = [row["rule_id"], row["commit"], row["file"], row.get("line"), row.get("run"), row.get("artifact")]
        review = hashlib.sha256(json.dumps(info).encode()).hexdigest()[:32]
        location = "run-" + str(row["run"]) if row.get("run") else row["commit"]
        pending[review] = [row["rule_id"], location]
    for key in reviews:
        pending.pop(key, None)
    checked_pending(pending)
    if pending or "open_reviews" in state:
        state["open_reviews"] = pending
    return [{"rule_id": rule, "commit": location, "review": key} for key, (rule, location) in pending.items()]


def review_title(repo: str, row: dict, errors: list[str]) -> str:
    kind = "发现及执行错误" if errors and row else "执行错误" if errors else "待复核"
    location = str(row.get("commit", ""))
    if not re.fullmatch(r"(?:[0-9a-f]{40}|run-[0-9]{1,20}|unknown)", location):
        location = ""
    rule = str(row.get("rule_id", ""))
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,75}", rule):
        rule = ""
    return f"security-scan {kind} {repo} {rule} {location} {row.get('review', '')}"[:200]


def send_ops_alert(repo: str, findings: list[dict], errors: list[str]) -> None:
    url = os.environ.get("OPS_ALERT_COMPANY_URL", "").strip()
    key = os.environ.get("OPS_ALERT_COMPANY_KEY", "").strip()
    if not url or not key:
        raise ScanError("ops-alert-config-missing")
    ns = os.environ.get("OPS_ALERT_COMPANY_NS", "company").strip() or "company"
    db = os.environ.get("OPS_ALERT_COMPANY_DB", "main").strip() or "main"
    access = os.environ.get("OPS_ALERT_COMPANY_ACCESS", "ops_alert_writer").strip() or "ops_alert_writer"
    signin = rpc_request(url, {}, "signin", [{"NS": ns, "DB": db, "AC": access, "key": key}])
    token = signin if isinstance(signin, str) else (signin or {}).get("access") or (signin or {}).get("token")
    if not token:
        raise ScanError("ops-alert-signin-invalid")
    today = utcnow().date().isoformat()
    repo_slug = repo.rsplit("/", 1)[-1]
    alert = {
        "source": "surreal-ck-host",
        "key": f"security-scan:{repo_slug}:{today}"[:200],
        "severity": "critical",
        "title": f"security-scan 失败：{repo_slug}"[:200],
        "detail": {
            "count": len(findings),
            "failures": len(errors),
            "attempts": 1,
            "exitCode": 1,
        },
        "occurred_at": iso_now(),
    }
    for row in findings or [{}]:
        alert["title"] = review_title(repo_slug, row, errors)
        alert["key"] = f"security-scan:{repo_slug}:{today}:{row.get('review', 'execution')}"[:200]
        result = rpc_request(url, {"Authorization": f"Bearer {token}", "surreal-ns": ns, "surreal-db": db},
                             "query", ["fn::ops_alert_report($source, $key, $severity, $title, $detail, <datetime>$occurred_at)",
                                        {name: alert[name] for name in ("source", "key", "severity", "title", "detail", "occurred_at")}])
        if not isinstance(result, list) or not result or result[0].get("status") != "OK":
            raise ScanError("ops-alert-write-failed")



def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--gitleaks", default=os.environ.get("GITLEAKS_BIN", "gitleaks"))
    parser.add_argument("--dependency-command", default="")
    state = parser.add_mutually_exclusive_group()
    state.add_argument("--state-file", type=Path, help="read and save a local checkpoint")
    state.add_argument("--actions-checkpoint", type=Path, help="restore from trusted Actions artifacts; write only this local publication file")
    parser.add_argument("--ref-name", default=os.environ.get("GITHUB_REF_NAME", "main"))
    parser.add_argument("--no-save", action="store_true")
    return parser.parse_args()


def main_inner() -> int:
    args = parse_args()
    root = args.root.resolve()
    token = os.environ.get("GITHUB_TOKEN", "")
    if not args.repo:
        print("security-scan: missing repo", file=sys.stderr)
        return 2
    if not token and args.state_file is None:
        print("security-scan: missing GITHUB_TOKEN", file=sys.stderr)
        return 2
    if args.actions_checkpoint is not None and not re.fullmatch(r"[1-9][0-9]*", os.environ.get("GITHUB_RUN_ID", "")):
        print("security-scan: missing Actions run id", file=sys.stderr)
        return 2
    if args.actions_checkpoint is None and args.state_file is None and not args.no_save:
        print("security-scan: choose --actions-checkpoint, --state-file, or --no-save", file=sys.stderr)
        return 2
    if not os.environ.get("OPS_ALERT_COMPANY_URL", "").strip() or not os.environ.get("OPS_ALERT_COMPANY_KEY", "").strip():
        # 只在有 finding 时才要求告警配置会静默失配：配置缺失本身就是 fail-closed 扫描失败。
        print("security-scan: missing OPS_ALERT_COMPANY_URL/OPS_ALERT_COMPANY_KEY", file=sys.stderr)
        return 2
    errors: list[str] = []
    findings: list[dict] = []
    checkpoint_problem = None
    recovery_notice = None
    state_source = None
    try:
        if args.actions_checkpoint is not None:
            state, state_source, checkpoint_problem = load_actions_checkpoint(
                token, args.repo, root, int(os.environ["GITHUB_RUN_ID"]))
            print(f"security-scan checkpoint source={state_source}")
            if checkpoint_problem:
                recovery_notice = "checkpoint-fallback:" + checkpoint_problem
                errors.append(recovery_notice)
        elif args.state_file is not None and args.state_file.exists():
            state = checkpoint_from_bytes(args.state_file.read_bytes())
        else:
            state = load_baseline(root)
        previous = compact_checkpoint(state)
    except ScanError as error:
        print(f"security-scan: state read failed {error}")
        # 状态不可读时不能用空 cursor 重扫/覆写；直接 fail-closed 并告警。
        try:
            send_ops_alert(args.repo, [], [f"state-read:{error}"])
            print("security-scan ops_alert sent")
        except ScanError as alert_error:
            print(f"security-scan ops_alert failed {alert_error}", file=sys.stderr)
        return 1
    dep_error = run_dependency_gate(args.dependency_command, root)
    if dep_error:
        errors.append(dep_error)
    max_seconds = int(os.environ.get("SECURITY_SCAN_MAX_SECONDS", "2400") or "2400")
    deadline = time.monotonic() + max_seconds
    with tempfile.TemporaryDirectory(prefix="security-scan-") as tmp_name:
        tmp = Path(tmp_name)
        try:
            git_findings, git_state = scan_git(root, args.gitleaks, state, tmp, deadline)
            findings.extend(git_findings)
            # workflow_dispatch 可在临时分支做告警演练；git cursor 只跟随默认分支，
            # 否则删除演练分支后 main 与 cursor 不再是祖先链，后续扫描会 fail-closed。
            if args.ref_name == "main":
                state["git"] = {**dict(state.get("git") or {}), **git_state}
        except ScanError as error:
            errors.append(f"git:{error}")
        for kind, processor in (("runs", process_runs), ("artifacts", process_artifacts)):
            try:
                found, item_errors, section = processor(token, args.repo, args.gitleaks, state, tmp, deadline)
                findings.extend(found)
                errors.extend(item_errors)
                state[kind] = section
            except Exception as error:
                errors.append(f"{kind}:{type(error).__name__}")
    findings = reconcile_reviews(root, state, findings)
    if findings:
        print(f"::error title=Security findings::Open reviews: {len(findings)}")
    if errors:
        print(f"::error title=Scan execution errors::Errors: {len(errors)}")
    print(f"security-scan summary findings={len(findings)} errors={len(errors)}")
    for error in errors:
        safe = re.sub(r"[^A-Za-z0-9:_.-]+", "-", str(error))[:160]
        print(f"security-scan error {safe}")
    alert_sent = False
    if findings or errors:
        try:
            send_ops_alert(args.repo, findings, errors)
        except ScanError as error:
            print(f"security-scan ops_alert failed {error}", file=sys.stderr)
            return 1
        print("security-scan ops_alert sent")
        alert_sent = True
    state_write_error = None
    if not args.no_save:
        try:
            if args.actions_checkpoint is not None:
                if args.ref_name != "main" or os.environ.get("GITHUB_REF") != "refs/heads/main":
                    print("security-scan checkpoint withheld=non-main")
                elif checkpoint_problem and not checkpoint_problem.startswith("verified-corrupt:"):
                    # A newer valid checkpoint may just be temporarily inaccessible.
                    print("security-scan checkpoint withheld=conservative-fallback")
                elif state_source == "durable" and any(error != recovery_notice for error in errors):
                    # Publish a recovered checkpoint only without unresolved scan errors.
                    print("security-scan checkpoint withheld=recovery-incomplete")
                elif save_actions_checkpoint(token, args.repo, root, previous, state, args.actions_checkpoint):
                    print("security-scan checkpoint ready")
                else:
                    print("security-scan checkpoint withheld=stale-or-unscanned-main")
            elif args.state_file is not None:
                save_local_checkpoint(state, args.state_file)
        except ScanError as error:
            state_write_error = error
            print(f"security-scan state write failed {error}", file=sys.stderr)
    if state_write_error is not None:
        if not alert_sent:
            try:
                send_ops_alert(args.repo, findings, [*errors, f"state-write:{state_write_error}"])
            except ScanError as error:
                print(f"security-scan ops_alert failed {error}", file=sys.stderr)
            else:
                print("security-scan ops_alert sent")
        return 1
    return 1 if findings or errors else 0


def main() -> int:
    try:
        return main_inner()
    except Exception as error:
        # 任何未预期异常都不能静默：输出只含异常类名，告警 detail 也只做计数。
        print(f"security-scan fatal {type(error).__name__}", file=sys.stderr)
        repo = os.environ.get("GITHUB_REPOSITORY", "unknown/unknown")
        try:
            send_ops_alert(repo, [], [f"fatal:{type(error).__name__}"])
            print("security-scan ops_alert sent")
        except Exception as alert_error:
            print(f"security-scan ops_alert failed {type(alert_error).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
