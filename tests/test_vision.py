import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "src"))

from vision.engine import audit_terraform, audit_k8s, audit_dockerfile, audit_directory
from vision.mcp_server import handle_request


class TestVisionEngine(unittest.TestCase):
    def _read(self, rel_path: str) -> str:
        with open(os.path.join(ROOT, rel_path), "r", encoding="utf-8") as fh:
            return fh.read()

    def test_vulnerable_terraform(self):
        rep = audit_terraform(self._read("samples/vulnerable_aws.tf"), "samples/vulnerable_aws.tf")
        self.assertEqual(rep["status"], "FAIL")
        self.assertEqual(rep["grade"], "F")
        rule_ids = {f["rule_id"] for f in rep["findings"]}
        self.assertTrue({"VISION-001", "VISION-002", "VISION-003", "VISION-004", "VISION-005"}.issubset(rule_ids))

    def test_hardened_terraform(self):
        rep = audit_terraform(self._read("samples/hardened_aws.tf"), "samples/hardened_aws.tf")
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["risk_score"], 100)
        self.assertEqual(rep["total_findings"], 0)

    def test_vulnerable_k8s(self):
        rep = audit_k8s(self._read("samples/vulnerable_k8s.yaml"), "samples/vulnerable_k8s.yaml")
        self.assertEqual(rep["status"], "FAIL")
        self.assertEqual(rep["grade"], "F")
        rule_ids = {f["rule_id"] for f in rep["findings"]}
        self.assertIn("VISION-006", rule_ids)
        self.assertIn("VISION-007", rule_ids)

    def test_hardened_k8s(self):
        rep = audit_k8s(self._read("samples/hardened_k8s.yaml"), "samples/hardened_k8s.yaml")
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["risk_score"], 100)

    def test_vulnerable_dockerfile(self):
        rep = audit_dockerfile(self._read("samples/Dockerfile.vulnerable"), "samples/Dockerfile.vulnerable")
        self.assertEqual(rep["status"], "FAIL")
        rule_ids = {f["rule_id"] for f in rep["findings"]}
        self.assertIn("VISION-005", rule_ids)
        self.assertIn("VISION-008", rule_ids)

    def test_mcp_server_protocol(self):
        init_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "vision-iac-security")

        tools_resp = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertEqual(
            names,
            ["vision_audit_terraform", "vision_audit_k8s", "vision_audit_dockerfile", "vision_audit_directory"],
        )

        call_resp = handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vision_audit_terraform",
                "arguments": {"content": self._read("samples/hardened_aws.tf"), "filename": "hardened_aws.tf"},
            },
        })
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(payload["status"], "PASS")
        self.assertEqual(payload["risk_score"], 100)


if __name__ == "__main__":
    unittest.main()
