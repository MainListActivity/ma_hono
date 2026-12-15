#!/usr/bin/env python3
"""security-scan.py 离线单元测试；不触网、不输出任何测试 secret。"""
import importlib.util
import os
from pathlib import Path
import unittest
from unittest import mock
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("security_scan", HERE / "security-scan.py")
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class SecurityScanTest(unittest.TestCase):
    def test_public_finding_only_file_commit_rule(self):
        row = {
            "File": "input.zip!trace.network",
            "Commit": "abc123",
            "RuleID": "generic-api-key",
            "Secret": "fixture-value",
            "Match": "token=fixture-value",
        }
        public = MODULE.public_finding(row, "fallback")
        self.assertEqual(set(public), {"file", "commit", "rule_id"})
        encoded = str(public)
        self.assertNotIn("fixture-value", encoded)
        self.assertEqual(public["commit"], "abc123")

    def test_targeted_false_positive_suppression(self):
        cases = [
            {"Match": "PUBLIC_PADDLE_CLIENT_TOKEN=live_public", "Secret": "live_public"},
            {"Match": "claim_access_token=fixture url=http://127.0.0.1:18763", "Secret": "fixture"},
            {"Match": "key SHA-256 digest: deadbeef", "Secret": "deadbeef"},
            {"Match": "client_id=uuid", "Secret": "123e4567-e89b-12d3-a456-426614174000"},
            {"Match": "REGISTRATION_TOKENS_KV_ID=uuid", "Secret": "123e4567-e89b-12d3-a456-426614174000"},
            {"Match": "REGISTRATION_TOKENS_KV_ID=0123456789abcdef0123456789abcdef", "Secret": "abcdef12"},
        ]
        for row in cases:
            with self.subTest(row=row["Match"]):
                self.assertTrue(MODULE.suppress_finding(row))

    def test_uuid_secret_without_public_identifier_context_is_not_suppressed(self):
        row = {"Match": "api_key=uuid", "Secret": "123e4567-e89b-12d3-a456-426614174000"}
        self.assertFalse(MODULE.suppress_finding(row))

    def test_claim_fixture_without_localhost_is_not_suppressed(self):
        row = {"Match": "claim_access_token=fixture url=https://l.maplayer.top", "Secret": "fixture"}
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
            "OPS_ALERT_COMPANY_KEY": "fixture-company-key",
        }, clear=False), mock.patch.object(MODULE, "rpc_request", side_effect=fake_rpc):
            MODULE.send_ops_alert("MainListActivity/ma_hono", [{"file": "f", "commit": "c", "rule_id": "r"}], ["artifact:x"])

        query = calls[1][1]
        variables = query[1]
        self.assertEqual(variables["source"], "surreal-ck-host")
        self.assertEqual(set(variables["detail"]), {"count", "failures", "attempts", "exitCode"})
        self.assertTrue(all(isinstance(value, int) for value in variables["detail"].values()))
        self.assertNotIn("fixture-company-key", str(variables))
        self.assertNotIn("fixture-company-key", str(calls[1][2]))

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
                "OPS_ALERT_COMPANY_KEY": "fixture-company-key",
            }, clear=False):
                MODULE.send_ops_alert("MainListActivity/ma_hono", [], ["dependency-gate-exit-1"])
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual([call["method"] for call in seen], ["signin", "query"])
        self.assertNotIn("fixture-company-key", str(seen[1]))


if __name__ == "__main__":
    unittest.main()
