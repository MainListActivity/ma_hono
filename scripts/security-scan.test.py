#!/usr/bin/env python3
"""security-scan.py 离线单元测试；不触网、不输出任何测试 secret。"""
import importlib.util
import hashlib
import os
from pathlib import Path
import unittest
from unittest import mock
import json
import threading
import tempfile
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("security_scan", HERE / "security-scan.py")
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)

REPO = "MainListActivity/ma_hono"
HEAD = "a" * 40
OLD = "b" * 40


def checkpoint(head=HEAD, cursor=30):
    return {"version": 1, "git": {"head_sha": head},
            "runs": {"cursor_id": cursor, "retry_ids": [12, 16], "permanent_gap_ids": [8]},
            "artifacts": {"cursor_id": cursor + 1, "retry_ids": [9], "permanent_gap_ids": [5]}}


def flow(run_id, **patch):
    return {"id": run_id, "status": "completed", "head_branch": "main",
            "head_repository": {"full_name": REPO}, "path": MODULE.STATE_WORKFLOW, "event": "schedule",
            "run_attempt": 2, "conclusion": "failure", **patch}


class CheckpointTest(unittest.TestCase):
    def test_local_file_only_allowlisted_progress_no_git_write(self):
        baseline = checkpoint()
        rich = {**baseline, "report": "fixture-value", "git": {**baseline["git"], "commits": 8}}
        rich["runs"] = {**baseline["runs"], "finding_body": "fixture-value"}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(MODULE, "request", side_effect=AssertionError("no API for saving")):
            output = Path(tmp) / MODULE.STATE_PATH
            MODULE.save_local_checkpoint(rich, output)
            self.assertEqual(json.loads(output.read_text()), baseline)

    def test_durable_checkpoint_requires_pinned_digest_schema_and_ancestor(self):
        raw = json.dumps(checkpoint()).encode()
        digest = hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / MODULE.DURABLE_CHECKPOINT_PATH
            path.parent.mkdir()
            path.write_bytes(raw)
            with mock.patch.object(MODULE, "DURABLE_CHECKPOINT_DIGEST", digest), \
                 mock.patch.object(MODULE, "api_json", side_effect=AssertionError("no GitHub reads")), \
                 mock.patch.object(MODULE, "run_quiet", return_value=mock.Mock(returncode=0)) as git:
                self.assertEqual(MODULE.read_durable_checkpoint(root), checkpoint())
                self.assertEqual(git.call_args.args[0], ["git", "merge-base", "--is-ancestor", HEAD, "HEAD"])
                git.return_value.returncode = 1
                with self.assertRaisesRegex(MODULE.ScanError, "head-not-ancestor"):
                    MODULE.read_durable_checkpoint(root)
                path.write_bytes(raw + b" ")
                with self.assertRaisesRegex(MODULE.ScanError, "durable-digest-mismatch"):
                    MODULE.read_durable_checkpoint(root)
                path.unlink()
                with self.assertRaisesRegex(MODULE.ScanError, "durable-unreadable"):
                    MODULE.read_durable_checkpoint(root)
        for bad in [{}, {**checkpoint(), "version": "1"}, checkpoint("invalid-sha"), checkpoint(cursor=-1)]:
            with self.assertRaises(MODULE.ScanError):
                MODULE.checkpoint_from_bytes(json.dumps(bad).encode())

    def test_checked_in_fallback_verifies_without_any_network(self):
        history = MODULE.run_quiet(["git", "rev-parse", "--is-shallow-repository"], cwd=HERE)
        if history.returncode != 0 or history.stdout.strip() != b"false":
            self.skipTest("full Git checkout verified by Security scan workflow")
        with mock.patch.object(MODULE, "request", side_effect=AssertionError("no API")):
            state = MODULE.read_durable_checkpoint(HERE.parent)
        self.assertEqual(state["git"]["head_sha"], "f068df8e4d18c8c8d889e6da79ec762e849ffa6b")
        self.assertEqual(state["runs"]["retry_ids"], [50353068340])
        self.assertEqual(state["artifacts"]["cursor_id"], 0)

    def test_trusted_artifact_can_come_from_a_failed_scan_but_not_a_fork_or_current_run(self):
        calls = []
        runs = [flow(100), flow(99, head_branch="test-branch"), flow(98, head_repository={"full_name": "elsewhere/fork"}),
                flow(97, status="in_progress"), flow(96, path=".github/workflows/invalid.yml"), flow(95)]
        name = MODULE.STATE_ARTIFACT + "-2"
        item = {"name": name, "id": 12345, "size_in_bytes": 400, "expired": False}

        def api(_token, url):
            calls.append(url)
            if "workflows/security-scan.yml/runs" in url:
                return {"workflow_runs": runs}
            self.assertIn("/runs/95/artifacts?name=" + name, url)
            return {"artifacts": [item, {"name": "unexpected"}]}

        def download(_token, url, dest):
            self.assertTrue(url.endswith("/actions/artifacts/12345/zip"))
            with zipfile.ZipFile(dest, "w") as archive:
                archive.writestr(MODULE.STATE_PATH, json.dumps(checkpoint()))

        with mock.patch.object(MODULE, "api_json", side_effect=api), mock.patch.object(MODULE, "download_zip", side_effect=download):
            self.assertEqual(MODULE.read_checkpoint_artifact("fixture", REPO, 100), checkpoint())
            self.assertEqual(len(calls), 2)

    def test_durable_replay_for_missing_expired_and_corrupt_without_legacy_ref(self):
        for case in ("missing", "expired", "corrupt", "corrupt-coverage-gap"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                original = checkpoint(OLD, 18)
                raw = json.dumps(original).encode()
                path = root / MODULE.DURABLE_CHECKPOINT_PATH
                path.parent.mkdir()
                path.write_bytes(raw)
                output = root / MODULE.STATE_PATH
                options = mock.Mock(root=root, repo=REPO, state_file=None, actions_checkpoint=output,
                                    no_save=False, ref_name="main", gitleaks="synthetic",
                                    dependency_command="defined")
                expired = case == "expired"
                corrupt = case.startswith("corrupt")
                gap = case.endswith("gap")
                visited = []

                def api(_token, url):
                    if "/workflows/" in url:
                        return {"workflow_runs": [flow(70)]}
                    if "/runs/70/artifacts?name=" in url:
                        return {"artifacts": [] if case == "missing" else
                                [{"name": MODULE.STATE_ARTIFACT + "-2", "id": 123, "size_in_bytes": 300,
                                  "expired": expired}]}
                    if url.endswith("/git/ref/heads/main"):
                        return {"object": {"sha": HEAD}}
                    raise AssertionError("Unexpected API: old ref or writes not allowed")

                def download(_token, url, dest):
                    self.assertTrue(corrupt and url.endswith("/actions/artifacts/123/zip"))
                    dest.write_bytes(b"this completed download is not a ZIP")

                def git_scan(_root, _scanner, state, _tmp, _deadline):
                    self.assertEqual(state["git"]["head_sha"], OLD)
                    visited.append("git")
                    return [], {"head_sha": HEAD}

                def stream_scan(domain):
                    def one(_token, _repo, _scanner, state, _tmp, _deadline):
                        self.assertEqual(state[domain]["cursor_id"], checkpoint(OLD, 18)[domain]["cursor_id"])
                        self.assertEqual(state[domain]["retry_ids"], checkpoint(OLD, 18)[domain]["retry_ids"])
                        visited.append(domain)
                        return ([], ["coverage-incomplete"] if gap and domain == "runs" else [],
                                {**state[domain], "cursor_id": state[domain]["cursor_id"] + 3})
                    return one

                env = {"OPS_ALERT_COMPANY_URL": "https://fixture.invalid", "OPS_ALERT_COMPANY_KEY": "fixture-only",
                       "GITHUB_RUN_ID": "77", "GITHUB_TOKEN": "fixture-token", "GITHUB_REF": "refs/heads/main"}
                with mock.patch.dict(os.environ, env), \
                     mock.patch.object(MODULE, "DURABLE_CHECKPOINT_DIGEST", hashlib.sha256(raw).hexdigest()), \
                     mock.patch.object(MODULE, "parse_args", return_value=options), \
                     mock.patch.object(MODULE, "api_json", side_effect=api), \
                     mock.patch.object(MODULE, "download_zip", side_effect=download), \
                     mock.patch.object(MODULE, "check_checkpoint_ancestor", side_effect=lambda _root, state: state), \
                     mock.patch.object(MODULE, "git_output", return_value=HEAD), \
                     mock.patch.object(MODULE, "run_dependency_gate", return_value=None) as dep, \
                     mock.patch.object(MODULE, "scan_git", side_effect=git_scan), \
                     mock.patch.object(MODULE, "process_runs", side_effect=stream_scan("runs")), \
                     mock.patch.object(MODULE, "process_artifacts", side_effect=stream_scan("artifacts")), \
                     mock.patch.object(MODULE, "send_ops_alert") as alert:
                    self.assertEqual(MODULE.main_inner(), int(corrupt))
                    self.assertEqual(alert.call_count, int(corrupt))
                    dep.assert_called_once()
                self.assertEqual(visited, ["git", "runs", "artifacts"])
                self.assertEqual(output.exists(), not gap)
                if not gap:
                    res = MODULE.checkpoint_from_bytes(output.read_bytes())
                    self.assertEqual(res["git"]["head_sha"], HEAD)
                    self.assertEqual(res["runs"]["cursor_id"], 21)
                    self.assertEqual(res["runs"]["retry_ids"], [12, 16])
                    self.assertEqual(res["artifacts"]["permanent_gap_ids"], [5])

    def test_artifact_digest_and_layout_are_verified_before_restore(self):
        item = {"name": MODULE.STATE_ARTIFACT + "-2", "id": 44, "size_in_bytes": 250, "expired": False}

        def download(_token, _url, dest):
            with zipfile.ZipFile(dest, "w") as archive:
                archive.writestr("../unexpected.json", json.dumps(checkpoint()))

        with mock.patch.object(MODULE, "api_json",
                side_effect=lambda _token, url: {"workflow_runs": [flow(90)]} if "/workflows/" in url else {"artifacts": [item]}), \
             mock.patch.object(MODULE, "download_zip", side_effect=download):
            item["digest"] = "sha256:" + "0" * 64
            with self.assertRaisesRegex(MODULE.ScanError, "artifact-digest-mismatch"):
                MODULE.read_checkpoint_artifact("fixture", REPO, 100)
            del item["digest"]
            with self.assertRaisesRegex(MODULE.ScanError, "archive-layout-invalid"):
                MODULE.read_checkpoint_artifact("fixture", REPO, 100)

    def test_inaccessible_or_regressed_artifact_never_becomes_the_base(self):
        base = checkpoint(OLD, 30)
        with mock.patch.object(MODULE, "read_checkpoint_artifact", side_effect=MODULE.ScanError("github-api-http-403")), \
             mock.patch.object(MODULE, "read_durable_checkpoint", return_value=base):
            result, source, warning = MODULE.load_actions_checkpoint("fixture", REPO, Path("."), 100)
        self.assertEqual(result, base)
        self.assertEqual((source, warning), ("durable", "github-api-http-403"))
        with mock.patch.object(MODULE, "read_checkpoint_artifact", return_value=checkpoint(OLD, 21)), \
             mock.patch.object(MODULE, "read_durable_checkpoint", return_value=base):
            self.assertEqual(MODULE.load_actions_checkpoint("fixture", REPO, Path("."), 100),
                             (base, "durable", "checkpoint-artifact-precedes-durable"))

    def test_stale_main_and_cursor_regression_cannot_publish(self):
        prev = checkpoint(OLD, 30)
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(MODULE, "git_output", return_value=HEAD), \
             mock.patch.object(MODULE, "api_json", return_value={"object": {"sha": OLD}}) as api:
            output = Path(tmp) / MODULE.STATE_PATH
            with self.assertRaisesRegex(MODULE.ScanError, "cursor-regression"):
                MODULE.save_actions_checkpoint("fixture", REPO, Path("."), prev, checkpoint(HEAD, 28), output)
            self.assertFalse(MODULE.save_actions_checkpoint("fixture", REPO, Path("."), prev, checkpoint(HEAD, 33), output))
            self.assertFalse(output.exists())
            api.return_value = {"object": {"sha": HEAD}}
            self.assertTrue(MODULE.save_actions_checkpoint("fixture", REPO, Path("."), prev, checkpoint(HEAD, 33), output))
            self.assertEqual(json.loads(output.read_text()), checkpoint(HEAD, 33))

    def test_failed_checkpoint_restore_keeps_all_real_scan_stages_and_blocks_publication(self):
        original = checkpoint(OLD, 12)
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / MODULE.STATE_PATH
            options = mock.Mock(root=Path(tmp), repo=REPO, state_file=None, actions_checkpoint=output, no_save=False,
                                ref_name="main", gitleaks="offline-synthetic", dependency_command="defined")
            with mock.patch.dict(os.environ, {"OPS_ALERT_COMPANY_URL": "https://fixture.invalid",
                     "OPS_ALERT_COMPANY_KEY": "fixture-only", "GITHUB_RUN_ID": "77", "GITHUB_TOKEN": "fixture-token",
                     "GITHUB_REF": "refs/heads/main"}), \
                 mock.patch.object(MODULE, "parse_args", return_value=options), \
                 mock.patch.object(MODULE, "load_actions_checkpoint", return_value=(original, "durable", "github-api-http-403")), \
                 mock.patch.object(MODULE, "run_dependency_gate", return_value=None) as dependencies, \
                 mock.patch.object(MODULE, "scan_git", return_value=([], {"head_sha": HEAD})) as git, \
                 mock.patch.object(MODULE, "process_runs", return_value=([], [], original["runs"])) as logs, \
                 mock.patch.object(MODULE, "process_artifacts", return_value=([], [], original["artifacts"])) as archives, \
                 mock.patch.object(MODULE, "send_ops_alert") as alert, \
                 mock.patch.object(MODULE, "save_actions_checkpoint") as save:
                self.assertEqual(MODULE.main_inner(), 1)
                for method in (dependencies, git, logs, archives, alert):
                    method.assert_called_once()
                save.assert_not_called()
                self.assertFalse(output.exists())


class SecurityScanTest(unittest.TestCase):
    def test_public_finding_only_file_commit_rule(self):
        row = {
            "File": "input.zip!trace.network",
            "Commit": "abc123",
            "RuleID": "generic-api-key",
            "Sec" + "ret": "fixture-value",
            "Match": "token=fixture-value",
        }
        public = MODULE.public_finding(row, "fallback")
        self.assertEqual(set(public), {"file", "commit", "rule_id"})
        encoded = str(public)
        self.assertNotIn("fixture-value", encoded)
        self.assertEqual(public["commit"], "abc123")

    def test_targeted_false_positive_suppression(self):
        cases = [
            {"Match": "PUBLIC_PADDLE_CLIENT_TOKEN=live_public", "Sec" + "ret": "live_public"},
            {"Match": "claim_access_token=fixture url=http://127.0.0.1:18763", "Sec" + "ret": "fixture"},
            {"Match": "key SHA-256 digest: deadbeef", "Sec" + "ret": "deadbeef"},
            {"Match": "client_id=uuid", "Sec" + "ret": "123e4567-e89b-12d3-a456-426614174000"},
            {"Match": "REGISTRATION_TOKENS_KV_ID=uuid", "Sec" + "ret": "123e4567-e89b-12d3-a456-426614174000"},
            {"Match": "REGISTRATION_TOKENS_KV_ID=0123456789abcdef0123456789abcdef", "Sec" + "ret": "abcdef12"},
        ]
        for row in cases:
            with self.subTest(row=row["Match"]):
                self.assertTrue(MODULE.suppress_finding(row))


    def test_finite_main_deploy_log_allowlist(self):
        line = b"2026-12-18T17:36:00.0000000Z ma_auth_deploy stage=w5_d1_migrate status=applied"
        alphabet = b"aE4yT1jU0N3vX8sL6P7kQ9Zw"
        fixture = b" API_KEY=" + alphabet
        files = {
            "0_deploy.txt": b"setup\n" + line + b"\r\n",
            "deploy/4_Deploy.txt": line + b"\n" + line + fixture + b"\n" + b"prologue " + line,
            "arbitrary.log": line,
            "deploy/5_Deploy.txt": line,
        }
        cases = [
            ("0_deploy.txt", 2, 2, "generic-api-key"),
            ("deploy/4_Deploy.txt", 1, 1, "generic-api-key"),
            ("deploy/4_Deploy.txt", 2, 2, "generic-api-key"),
            ("deploy/4_Deploy.txt", 3, 3, "generic-api-key"),
            ("arbitrary.log", 1, 1, "generic-api-key"),
            ("deploy/5_Deploy.txt", 1, 1, "generic-api-key"),
            ("deploy/4_Deploy.txt", 1, 1, "provider-specific-key"),
            ("deploy/4_Deploy.txt", 1, 2, "generic-api-key"),
            ("deploy/4_Deploy.txt", 100, 100, "generic-api-key"),
        ]
        rows = [{"File": f"/fixture/input.zip!{p}", "StartLine": start, "EndLine": end, "RuleID": rule}
                for p, start, end, rule in cases]
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "probe.zip"
            with zipfile.ZipFile(archive, "w") as out:
                for path, payload in files.items():
                    out.writestr(path, payload)
            self.assertEqual(MODULE.finite_deploy_log_allowlist(archive, rows), {0, 1})
            # Duplicate archive entries cannot establish which entry was scanned.
            with self.assertWarns(UserWarning), zipfile.ZipFile(archive, "a") as out:
                out.writestr("deploy/4_Deploy.txt", line)
            self.assertEqual(MODULE.finite_deploy_log_allowlist(archive, rows), {0})
            archive.write_bytes(b"truncated")
            self.assertEqual(MODULE.finite_deploy_log_allowlist(archive, rows), set())

    def test_main_deploy_provenance_does_not_apply_to_untrusted_runs(self):
        repo = "owner/repo"
        deploy = {"path": ".github/workflows/deploy.yml", "head_branch": "main",
                  "event": "push", "head_repository": {"full_name": repo}}
        self.assertTrue(MODULE.is_main_deploy_log(deploy, repo))
        for suffix in ("@main", "@refs/heads/main"):
            self.assertTrue(MODULE.is_main_deploy_log({**deploy, "path": deploy["path"] + suffix}, repo))
        for amendment in (
            {"path": ".github/workflows/deploy.yml@feature"},
            {"path": ".github/workflows/security-scan.yml"},
            {"head_branch": "unreviewed"},
            {"event": "pull_request"},
            {"head_repository": {"full_name": "fork/repo"}},
            {"head_repository": None},
        ):
            with self.subTest(amendment=amendment):
                self.assertFalse(MODULE.is_main_deploy_log({**deploy, **amendment}, repo))

    @unittest.skipUnless(os.environ.get("GITLEAKS_BIN"), "pinned gitleaks is installed by CI")
    def test_pinned_gitleaks_both_archive_views_and_nontrivial_negative(self):
        import time
        stage = b"2026-12-18T17:36:00.0000000Z ma_auth_deploy stage=w5_d1_migrate status=applied"
        other_public_stage = stage.replace(b"w5_d1_migrate status=applied",
                                           b"w5_d1_schema_readback status=verified version=1")
        synthetic = b" API_KEY=" + b"v9Q3tK4yM2qR7pN6fF0sX5aL"
        with tempfile.TemporaryDirectory() as temp:
            for verified_deploy, expected in ((False, 3), (True, 1)):
                with self.subTest(verified_deploy=verified_deploy):
                    work = Path(temp) / str(verified_deploy)
                    work.mkdir()
                    archive = work / "probe.zip"
                    with zipfile.ZipFile(archive, "w") as output:
                        output.writestr("0_deploy.txt", stage + b"\n" + other_public_stage + b"\n")
                        output.writestr("deploy/4_Deploy.txt", stage + b"\n")
                        output.writestr("deploy/7_other.txt", b"2026-12-18T17:36:00.0000000Z"
                                    + synthetic + b"\n")
                    remaining = MODULE.scan_zip(
                        os.environ["GITLEAKS_BIN"], archive, "fixture", work,
                        time.monotonic() + 60, main_deploy_log=verified_deploy,
                    )
                    self.assertEqual(len(remaining), expected, [row["file"] for row in remaining])
                    self.assertIn("input.zip!deploy/7_other.txt", {item["file"] for item in remaining})


    def test_exact_reviewed_source_uses_immutable_blob_and_line_digest(self):
        key = next(iter(MODULE.PUBLIC_DEPLOY_PHASE_GIT_LINES))
        path, line = key
        source = b"fixed deployment metadata"
        digest = hashlib.sha256(source).hexdigest()
        good = {"RuleID": "generic-api-key", "Commit": MODULE.PUBLIC_DEPLOY_PHASE_GIT_COMMIT,
                "File": path, "StartLine": line, "EndLine": line}
        lines = [b"other"] * (line - 1) + [source]
        fixture_blob = b"\n".join(lines)
        with mock.patch.dict(MODULE.PUBLIC_DEPLOY_PHASE_GIT_LINES, {key: digest}, clear=True):
            for amendment in ({"File": "wrong.py"}, {"Commit": "other"}, {"RuleID": "another"},
                              {"StartLine": line - 1}, {"EndLine": line + 1}):
                with mock.patch.object(MODULE, "run_quiet", side_effect=AssertionError("not a candidate")):
                    self.assertFalse(MODULE.approved_git_phase_literal({**good, **amendment}, HERE))
            with mock.patch.object(MODULE, "run_quiet", return_value=mock.Mock(returncode=0, stdout=fixture_blob)) as read:
                self.assertTrue(MODULE.approved_git_phase_literal(good, HERE))
                self.assertEqual(read.call_args.args[0],
                                 ["git", "show", f"{MODULE.PUBLIC_DEPLOY_PHASE_GIT_COMMIT}:{path}"])
            with mock.patch.object(MODULE, "run_quiet", return_value=mock.Mock(returncode=0, stdout=fixture_blob + b" extra")):
                self.assertFalse(MODULE.approved_git_phase_literal(good, HERE))
            with mock.patch.object(MODULE, "run_quiet", return_value=mock.Mock(returncode=2, stdout=b"")):
                self.assertFalse(MODULE.approved_git_phase_literal(good, HERE))

    @unittest.skipUnless(os.environ.get("GITLEAKS_BIN"), "pinned gitleaks is installed by CI")
    def test_pinned_gitleaks_historical_git_findings_match_only_three_reviewed_lines(self):
        root = HERE.parent
        commit = MODULE.PUBLIC_DEPLOY_PHASE_GIT_COMMIT
        with tempfile.TemporaryDirectory() as temp:
            rows = MODULE.run_gitleaks(
                os.environ["GITLEAKS_BIN"], ["git", f"--log-opts={commit}^..{commit}", str(root)],
                Path(temp) / "report.json", timeout=60,
            )
        actual = [row for row in rows if not MODULE.suppress_finding(row)]
        self.assertEqual(len(actual), 3)
        self.assertEqual({(r["File"], r["StartLine"]) for r in actual}, set(MODULE.PUBLIC_DEPLOY_PHASE_GIT_LINES))
        self.assertTrue(all(MODULE.approved_git_phase_literal(row, root) for row in actual))

    def test_uuid_secret_without_public_identifier_context_is_not_suppressed(self):
        row = {"Match": "api_key=uuid", "Sec" + "ret": "123e4567-e89b-12d3-a456-426614174000"}
        self.assertFalse(MODULE.suppress_finding(row))

    def test_claim_fixture_without_localhost_is_not_suppressed(self):
        row = {"Match": "claim_access_token=fixture url=https://l.maplayer.top", "Sec" + "ret": "fixture"}
        self.assertFalse(MODULE.suppress_finding(row))

    def test_retry_ids_are_bounded_sorted_ints(self):
        section = {"retry_ids": ["3", "1", "bad", 2, 2]}
        self.assertEqual(MODULE.retry_entries(section), [1, 2, 3])

    def test_ops_alert_uses_numeric_detail_and_never_logs_secret(self):
        calls = []

        def fake_rpc(url, headers, method, params):
            calls.append((method, params, headers))
            if method == "signin":
                return "fixture-session"
            return [{"status": "OK"}]

        with mock.patch.dict(os.environ, {
            "OPS_ALERT_COMPANY_URL": "https://company.example",
            "OPS_ALERT_COMPANY_KEY": "zzzz",
        }, clear=False), mock.patch.object(MODULE, "rpc_request", side_effect=fake_rpc):
            MODULE.send_ops_alert("MainListActivity/ma_hono", [{"file": "f", "commit": "c", "rule_id": "r"}], ["artifact:x"])

        query = calls[1][1]
        variables = query[1]
        self.assertEqual(variables["source"], "surreal-ck-host")
        self.assertEqual(set(variables["detail"]), {"count", "failures", "attempts", "exitCode"})
        self.assertTrue(all(isinstance(value, int) for value in variables["detail"].values()))
        self.assertNotIn("zzzz", str(variables))
        self.assertNotIn("zzzz", str(calls[1][2]))

    def test_in_progress_run_log_is_retried_until_completed(self):
        state = {"runs": {"cursor_id": 100, "retry_ids": [], "permanent_gap_ids": []}}
        run = {"id": 101, "head_sha": "abc", "status": "in_progress", "conclusion": None}
        with mock.patch.object(MODULE, "list_new_runs", return_value=[run]),              mock.patch.object(MODULE, "download_zip", side_effect=AssertionError("must not download incomplete logs")),              mock.patch.object(MODULE, "scan_zip", side_effect=AssertionError("must not scan")):
            with tempfile.TemporaryDirectory() as tmp:
                findings, errors, section = MODULE.process_runs("token", "MainListActivity/ma_hono", "gitleaks", state, Path(tmp), 9999999999)
        self.assertEqual(findings, [])
        self.assertEqual(errors, [])
        self.assertEqual(section["retry_ids"], [101])
        self.assertEqual(section["permanent_gap_ids"], [])

    def test_retry_run_fetches_live_metadata_and_does_not_scan_incomplete_logs(self):
        state = {"runs": {"cursor_id": 200, "retry_ids": [101], "permanent_gap_ids": []}}
        with mock.patch.object(MODULE, "list_new_runs", return_value=[]), \
             mock.patch.object(MODULE, "api_json", return_value={"id": 101, "head_sha": "abc", "status": "in_progress", "conclusion": None}), \
             mock.patch.object(MODULE, "download_zip", side_effect=AssertionError("must not download incomplete retry logs")):
            with tempfile.TemporaryDirectory() as tmp:
                findings, errors, section = MODULE.process_runs("token", "MainListActivity/ma_hono", "gitleaks", state, Path(tmp), 9999999999)
        self.assertEqual(findings, [])
        self.assertEqual(errors, [])
        self.assertEqual(section["retry_ids"], [101])

    def test_scan_deadline_keeps_unprocessed_window_in_retry(self):
        state = {"runs": {"cursor_id": 100, "retry_ids": [], "permanent_gap_ids": []}}
        run = {"id": 101, "head_sha": "abc", "status": "completed", "conclusion": "success"}
        with mock.patch.object(MODULE, "list_new_runs", return_value=[run]),              mock.patch.object(MODULE, "download_zip", side_effect=AssertionError("must not download")):
            with tempfile.TemporaryDirectory() as tmp:
                findings, errors, section = MODULE.process_runs("token", "MainListActivity/ma_hono", "gitleaks", state, Path(tmp), 0)
        self.assertEqual(findings, [])
        self.assertIn("run-scan-deadline", errors)
        self.assertEqual(section["cursor_id"], 100)
        self.assertEqual(section["retry_ids"], [101])

    def test_completed_run_success_advances_cursor_and_clears_retry(self):
        state = {"runs": {"cursor_id": 100, "retry_ids": [], "permanent_gap_ids": []}}
        run = {"id": 101, "head_sha": "abc", "status": "completed", "conclusion": "success"}
        def fake_download(_token, _url, dest):
            dest.write_bytes(b"zip")
        with mock.patch.object(MODULE, "list_new_runs", return_value=[run]),              mock.patch.object(MODULE, "download_zip", side_effect=fake_download),              mock.patch.object(MODULE, "scan_zip", return_value=[]):
            with tempfile.TemporaryDirectory() as tmp:
                findings, errors, section = MODULE.process_runs("token", "MainListActivity/ma_hono", "gitleaks", state, Path(tmp), 9999999999)
        self.assertEqual((findings, errors), ([], []))
        self.assertEqual(section["cursor_id"], 101)
        self.assertEqual(section["retry_ids"], [])

    def test_expired_artifact_is_recorded_as_permanent_gap_not_silently_skipped(self):
        state = {"artifacts": {"cursor_id": 100, "retry_ids": [], "permanent_gap_ids": []}}
        artifact = {"id": 101, "expired": True, "workflow_run": {"head_sha": "abc"}, "expires_at": "2026-12-15T00:00:00Z"}
        with mock.patch.object(MODULE, "list_new_artifacts", return_value=[artifact]),              mock.patch.object(MODULE, "download_zip", side_effect=AssertionError("must not download expired artifact")):
            with tempfile.TemporaryDirectory() as tmp:
                findings, errors, section = MODULE.process_artifacts("token", "MainListActivity/ma_hono", "gitleaks", state, Path(tmp), 9999999999)
        self.assertEqual(findings, [])
        self.assertEqual(errors, ["artifact-expired"])
        self.assertEqual(section["cursor_id"], 101)
        self.assertEqual(section["permanent_gap_ids"], [101])
        self.assertEqual(section["retry_ids"], [])

    def test_ops_alert_rpc_end_to_end_shape(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length).decode())
                seen.append(body)
                result = "fixture-session" if body["method"] == "signin" else [{"status": "OK"}]
                payload = json.dumps({"result": result}).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with mock.patch.dict(os.environ, {
                "OPS_ALERT_COMPANY_URL": f"http://127.0.0.1:{server.server_port}",
                "OPS_ALERT_COMPANY_KEY": "zzzz",
            }, clear=False):
                MODULE.send_ops_alert("MainListActivity/ma_hono", [], ["dependency-gate-exit-1"])
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual([call["method"] for call in seen], ["signin", "query"])
        self.assertNotIn("zzzz", str(seen[1]))


class ReviewTest(unittest.TestCase):
    def test_review_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = {}
            finding = {"rule_id": "generic-api-key", "commit": "a"*40,
                       "file": "sample", "run": 123, "Match": "NOT-FOR-OUTPUT"}
            first = MODULE.reconcile_reviews(root, state, [finding])
            self.assertEqual(MODULE.reconcile_reviews(root, state, []), first)
            self.assertNotIn("NOT-FOR-OUTPUT", json.dumps(state))
            title = MODULE.review_title("fixture", first[0], [])
            self.assertIn("generic-api-key", title)
            self.assertIn("run-123", title)
            self.assertNotIn("NOT-FOR-OUTPUT", title)
            self.assertIn("执行错误", MODULE.review_title("fixture", {}, ["timeout"]))
            (root / ".github").mkdir()
            path = root / ".github/security-scan-reviews.json"
            path.write_text(json.dumps({first[0]["review"]: "false-positive"}))
            self.assertEqual(MODULE.reconcile_reviews(root, state, []), [])
            self.assertEqual(len(MODULE.reconcile_reviews(root, state, [dict(finding, run=124)])), 1)
            path.write_text('{"*":"fixed"}')
            with self.assertRaises(MODULE.ScanError):
                MODULE.reconcile_reviews(root, state, [])

    def test_fixture_revision(self):
        row = {"RuleID":"generic-api-key", "Commit":"ee5921019deebe5cb962801afd9436ac65383334",
               "File":"tests/admin/service-principals.test.ts","StartLine":590,"EndLine":590}
        sample = (HERE.parent / row["File"]).read_bytes()
        with mock.patch.object(MODULE, "run_quiet",return_value=mock.Mock(returncode=0, stdout=sample)):
            self.assertTrue(MODULE.approved_test_input(row, HERE.parent))
        for change in ({"RuleID":"other"},{"Commit":"f"*40},{"File":"other"},{"StartLine":591},{"EndLine":591}):
            self.assertFalse(MODULE.approved_test_input({**row,**change}, HERE.parent))
        with mock.patch.object(MODULE, "run_quiet",return_value=mock.Mock(returncode=0, stdout=b"x\n"*590)):
            self.assertFalse(MODULE.approved_test_input(row, HERE.parent))
        data = checkpoint()
        MODULE.reconcile_reviews(HERE.parent,data,[{"rule_id":"rule","file":"f","commit":HEAD}])
        self.assertEqual(MODULE.compact_checkpoint(data)["open_reviews"],data["open_reviews"])

if __name__ == "__main__":
    unittest.main()
