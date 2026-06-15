import unittest
import json
import tempfile
from pathlib import Path
import copy
from route_sentinel import (
    evaluate,
    normalize_state,
    diagnose_telemetry,
    point_in_polygon,
    append_ledger,
    verify_ledger,
    EXAMPLES
)

class TestRouteSentinel(unittest.TestCase):
    def setUp(self):
        self.cleared_example = copy.deepcopy(EXAMPLES["cleared"])
        self.intercepted_example = copy.deepcopy(EXAMPLES["intercepted"])
        self.rolledback_example = copy.deepcopy(EXAMPLES["rolledback"])

    def test_point_in_polygon_basic(self):
        polygon = [[0.0, 0.0], [4.0, 0.0], [4.0, 4.0], [0.0, 4.0]]
        self.assertTrue(point_in_polygon(2.0, 2.0, polygon))
        self.assertFalse(point_in_polygon(5.0, 2.0, polygon))

    def test_point_in_polygon_empty(self):
        self.assertTrue(point_in_polygon(10.0, 10.0, []))

    def test_normalize_state_types(self):
        state = {
            "state_id": 12345,
            "telemetry": [
                {"timestamp": "100", "x": "1.5", "y": "2.5", "status": "ok"}
            ],
            "shape": {
                "allowed_polygon": [["-5", "-5"], ["5", "5"]]
            }
        }
        normalized = normalize_state(state)
        self.assertEqual(normalized["state_id"], "12345")
        self.assertEqual(normalized["telemetry"][0]["timestamp"], 100)
        self.assertEqual(normalized["telemetry"][0]["x"], 1.5)
        self.assertEqual(normalized["shape"]["allowed_polygon"][0], [-5.0, -5.0])

    def test_diagnose_telemetry_normal(self):
        state = {
            "telemetry": [
                {"timestamp": 1, "x": 0.0, "y": 0.0, "status": "ok"},
                {"timestamp": 2, "x": 2.0, "y": 3.0, "status": "ok"}
            ]
        }
        self.assertFalse(diagnose_telemetry(state))

    def test_diagnose_telemetry_status_anomaly(self):
        state = {
            "telemetry": [
                {"timestamp": 1, "x": 0.0, "y": 0.0, "status": "ok"},
                {"timestamp": 2, "x": 2.0, "y": 3.0, "status": "error"}
            ]
        }
        self.assertTrue(diagnose_telemetry(state))

    def test_diagnose_telemetry_distance_anomaly(self):
        # distance = sqrt(0 + 144) = 12.0 > 10.0
        state = {
            "telemetry": [
                {"timestamp": 1, "x": 0.0, "y": 0.0, "status": "ok"},
                {"timestamp": 2, "x": 0.0, "y": 12.0, "status": "ok"}
            ]
        }
        self.assertTrue(diagnose_telemetry(state))

    def test_verdict_cleared(self):
        res = evaluate(self.cleared_example)
        self.assertEqual(res["verdict"], "cleared")
        self.assertFalse(res["anomaly_detected"])
        self.assertEqual(len(res["violations"]), 0)

    def test_verdict_intercepted(self):
        res = evaluate(self.intercepted_example)
        self.assertEqual(res["verdict"], "intercepted")
        self.assertTrue(res["anomaly_detected"])
        self.assertEqual(res["rollback_restoration"]["status"], "failed")

    def test_verdict_rolledback(self):
        res = evaluate(self.rolledback_example)
        self.assertEqual(res["verdict"], "rolledback")
        self.assertTrue(res["anomaly_detected"])
        self.assertEqual(res["rollback_restoration"]["status"], "restored")
        self.assertEqual(res["rollback_restoration"]["x"], 0.0)

    def test_determinism(self):
        res1 = evaluate(self.cleared_example)
        res2 = evaluate(self.cleared_example)
        self.assertEqual(res1["commitments"]["combined_sha256"], res2["commitments"]["combined_sha256"])

    def test_reasons_accumulation(self):
        # An intercepted round should accumulate reasons in reasons list
        res = evaluate(self.intercepted_example)
        self.assertTrue(any("trajectory" in r for r in res["reasons"]))
        self.assertTrue(any("rollback" in r for r in res["reasons"]))

    def test_ledger_tampering(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ledger_path = Path(tmpdir) / "ledger.jsonl"
            
            # Append initial block
            res1 = evaluate(self.cleared_example)
            append_ledger(ledger_path, res1)
            
            # Append second block
            res2 = evaluate(self.rolledback_example)
            append_ledger(ledger_path, res2)
            
            # Verify normal
            status = verify_ledger(ledger_path)
            self.assertTrue(status["valid"])
            
            # Tamper with second block
            lines = ledger_path.read_text(encoding="utf-8").splitlines()
            tampered_entry = json.loads(lines[1])
            tampered_entry["verdict"] = "cleared"  # Tamper verdict
            lines[1] = json.dumps(tampered_entry)
            ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            
            # Verify tampered
            status_tampered = verify_ledger(ledger_path)
            self.assertFalse(status_tampered["valid"])

if __name__ == "__main__":
    unittest.main()
