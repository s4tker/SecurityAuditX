"""Dynamic tests against the live lab (127.0.0.1 only, in-memory data)."""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from helpers import LABS, run_json, run_script

spec = importlib.util.spec_from_file_location("live_lab", LABS / "live-lab" / "server.py")
live_lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live_lab)

TOKENS = {"SA_LAB_ALICE": "lab-token-alice", "SA_LAB_BOB": "lab-token-bob"}


class LiveLabTests(unittest.TestCase):
    def setUp(self):
        self.server, self.thread = live_lab.start(0)
        port = self.server.server_address[1]
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.scope = self.dir / "scope.json"
        self.scope.write_text(json.dumps({
            "environment": "local", "base_url": f"http://127.0.0.1:{port}",
            "allowed_path_prefixes": ["/api/"], "authorized_by": "test runner",
            "modes": ["dynamic", "controlled"], "max_requests": 100, "max_concurrency": 10,
            "payment_sandbox": True,
            "test_identities": {"alice": {"token_env": "SA_LAB_ALICE"}, "bob": {"token_env": "SA_LAB_BOB"}},
        }))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_check_target_accepts_lab(self):
        proc = run_script("check_target.py", "--scope", str(self.scope))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["allowed"])

    def test_access_matrix_detects_idor_and_fixed_endpoint(self):
        plan = self.dir / "plan.json"
        plan.write_text(json.dumps({"requests": [
            {"name": "v1 order 1", "path": "/api/v1/orders/1", "owner": "alice"},
            {"name": "v2 order 1", "path": "/api/v2/orders/1", "owner": "alice"},
            {"name": "v1 order 2", "path": "/api/v1/orders/2", "owner": "bob"},
        ]}))
        d = run_json("http_probe.py", "--scope", str(self.scope), "--plan", str(plan), "--delay", "0.05", env=TOKENS)
        states = {r["name"]: r["verdict"]["state"] for r in d["results"]}
        self.assertEqual(states, {"v1 order 1": "vulnerable", "v2 order 1": "denied-as-expected",
                                  "v1 order 2": "vulnerable"})
        v1 = [r for r in d["results"] if r["name"] == "v1 order 1"][0]
        self.assertEqual(v1["responses"]["anonymous"]["status"], 401)
        issue = v1["verdict"]["issues"][0]
        self.assertEqual((issue["identity"], issue["same_body_as_owner"]), ("bob", True))
        self.assertNotIn("lab-token", json.dumps(d))

    def test_race_condition_reproduced_on_vulnerable_endpoint(self):
        d = run_json("race_probe.py", "--scope", str(self.scope), "--confirm-controlled", "--payment",
                     "--path", "/api/v1/orders/1/pay", "--identity", "alice", "--count", "8",
                     "--verify-path", "/api/orders/1/charges", env=TOKENS)
        self.assertGreater(d["successes"], 1)
        charges = json.loads(d["verify"]["json"])["charges"]
        self.assertGreater(charges, 1, "duplicate charges expected on the vulnerable endpoint")

    def test_idempotent_endpoint_charges_once(self):
        d = run_json("race_probe.py", "--scope", str(self.scope), "--confirm-controlled", "--payment",
                     "--path", "/api/v2/orders/3/pay", "--identity", "alice", "--count", "8",
                     "--idempotency", "same", "--verify-path", "/api/orders/3/charges", env=TOKENS)
        self.assertEqual(json.loads(d["verify"]["json"])["charges"], 1)

    def test_system_proxy_is_ignored(self):
        """With a dead proxy configured, requests must still go straight to the lab."""
        dead_proxy = {"HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9",
                      "NO_PROXY": "", "no_proxy": ""}
        d = run_json("check_headers.py", "--scope", str(self.scope), "--path", "/api/health", env=dead_proxy)
        self.assertEqual(d["results"][0]["status"], 200)

    def test_check_headers_reports_missing_headers(self):
        d = run_json("check_headers.py", "--scope", str(self.scope), "--path", "/api/health")
        result = d["results"][0]
        missing = {i["header"] for i in result["missing_or_weak"]}
        self.assertIn("content-security-policy", missing)
        self.assertIn("x-content-type-options", missing)
        self.assertIn("server", result["disclosure_headers"])
        self.assertEqual(result["cors"]["state"], "no-cors-headers")


if __name__ == "__main__":
    unittest.main()
