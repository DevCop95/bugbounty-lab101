import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from mcp_probe import (  # noqa: E402
    INFO,
    OK,
    WEAK,
    build_probes,
    classify_response,
    format_findings,
)


def rpc(obj) -> str:
    return json.dumps(obj)


class BuildProbesTests(unittest.TestCase):
    def test_probe_set_is_stable_and_read_only(self):
        probes = build_probes()
        names = [p.name for p in probes]
        self.assertEqual(
            names,
            ["discover", "malformed_json", "unknown_method", "notification",
             "batch", "bad_origin", "bad_host"],
        )

    def test_notification_probe_has_no_id(self):
        notif = next(p for p in build_probes() if p.name == "notification")
        self.assertNotIn("id", notif.body)

    def test_malformed_probe_sends_invalid_json(self):
        bad = next(p for p in build_probes() if p.name == "malformed_json")
        with self.assertRaises(ValueError):
            json.loads(bad.payload().decode())

    def test_bad_origin_and_host_headers(self):
        probes = {p.name: p for p in build_probes()}
        self.assertIn("Origin", probes["bad_origin"].extra_headers)
        self.assertIn("Host", probes["bad_host"].extra_headers)


class ClassifyTests(unittest.TestCase):
    def verdict(self, name, status, body):
        return classify_response(name, status, {}, body)["verdict"]

    def test_discover_implemented_vs_missing(self):
        self.assertEqual(self.verdict("discover", 200, rpc({"jsonrpc": "2.0", "id": 1, "result": {"versions": []}})), INFO)
        f = classify_response("discover", 200, {}, rpc({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "x"}}))
        self.assertEqual(f["verdict"], INFO)
        self.assertIn("not implemented", f["note"])

    def test_malformed_json_parse_error(self):
        self.assertEqual(self.verdict("malformed_json", 200, rpc({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse"}})), OK)
        # No JSON-RPC parse error at all: a strict server should have produced one.
        self.assertEqual(self.verdict("malformed_json", 200, rpc({"jsonrpc": "2.0", "id": 1, "result": {}})), WEAK)

    def test_unknown_method(self):
        self.assertEqual(self.verdict("unknown_method", 200, rpc({"jsonrpc": "2.0", "id": 2, "error": {"code": -32601, "message": "x"}})), OK)
        self.assertEqual(self.verdict("unknown_method", 200, rpc({"jsonrpc": "2.0", "id": 2, "result": {"ran": True}})), WEAK)

    def test_notification_handling(self):
        self.assertEqual(self.verdict("notification", 202, ""), OK)
        self.assertEqual(self.verdict("notification", 200, ""), OK)
        # Returning a JSON-RPC response to a notification is a conformance defect.
        self.assertEqual(self.verdict("notification", 200, rpc({"jsonrpc": "2.0", "id": 1, "result": {}})), WEAK)

    def test_batch_accept_vs_reject(self):
        self.assertEqual(self.verdict("batch", 200, rpc([{"jsonrpc": "2.0", "id": 3, "result": {}}])), INFO)
        self.assertEqual(self.verdict("batch", 200, rpc({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "x"}})), OK)
        self.assertEqual(self.verdict("batch", 400, ""), OK)

    def test_origin_and_host_validation(self):
        self.assertEqual(self.verdict("bad_origin", 403, ""), OK)
        self.assertEqual(self.verdict("bad_origin", 200, rpc({"jsonrpc": "2.0", "id": 1, "result": {}})), WEAK)
        self.assertEqual(self.verdict("bad_host", 421, ""), OK)
        self.assertEqual(self.verdict("bad_host", 200, rpc({"jsonrpc": "2.0", "id": 1, "result": {}})), WEAK)

    def test_envelope_mismatch_is_flagged(self):
        # HTTP 200 but a JSON-RPC error: the WSTG-APIT-13 lesson.
        f = classify_response("discover", 200, {}, rpc({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "x"}}))
        self.assertIn("read the envelope", f["note"])
        # HTTP 500 but a JSON-RPC result.
        f2 = classify_response("unknown_method", 500, {}, rpc({"jsonrpc": "2.0", "id": 2, "result": {}}))
        self.assertIn("read the envelope", f2["note"])


class FormatTests(unittest.TestCase):
    def test_summary_counts_weak_findings(self):
        findings = [
            classify_response("bad_origin", 200, {}, rpc({"jsonrpc": "2.0", "id": 1, "result": {}})),
            classify_response("bad_host", 421, {}, ""),
        ]
        out = format_findings("https://host/mcp", findings)
        self.assertIn("https://host/mcp", out)
        self.assertIn("1 finding(s) flagged WEAK", out)


if __name__ == "__main__":
    unittest.main()
