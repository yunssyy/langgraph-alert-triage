"""阶段 1 单测:alert.json 摄入与输入状态机。标准库 unittest,零外部依赖。"""
import copy
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.ingest.alert_ingest import classify, extract_head, ingest  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def load_base():
    with open(os.path.join(FIXTURES, "alert_base.json"), encoding="utf-8") as f:
        return json.load(f)


class TestClassify(unittest.TestCase):
    def test_ok_medium(self):
        status, d = classify(load_base())
        self.assertEqual(status, "ok")
        self.assertEqual(len(d["candidates"]), 1)
        self.assertEqual(d["candidates"][0]["severity"], "medium")
        self.assertEqual(d["candidates"][0]["source_ip"], "192.168.31.128")

    def test_no_alerts_is_valid(self):
        raw = load_base()
        raw["alerts"] = []
        status, d = classify(raw)
        self.assertEqual(status, "no_alerts")
        self.assertEqual(d["candidates"], [])

    def test_unsupported_alert(self):
        raw = load_base()
        raw["alerts"][0]["type"] = "port_scan"
        status, d = classify(raw)
        self.assertEqual(status, "unsupported_alert")
        self.assertEqual(len(d["skipped"]), 1)
        self.assertEqual(d["skipped"][0]["type"], "port_scan")

    def test_mixed_supported_and_unsupported(self):
        raw = load_base()
        other = copy.deepcopy(raw["alerts"][0])
        other["type"] = "port_scan"
        other["id"] = "port_scan:1.2.3.4"
        raw["alerts"].append(other)
        status, d = classify(raw)
        self.assertEqual(status, "ok")
        self.assertEqual(len(d["candidates"]), 1)
        self.assertEqual(len(d["skipped"]), 1)

    def test_multi_alerts_sorted_by_severity(self):
        raw = load_base()
        low = copy.deepcopy(raw["alerts"][0])
        low["severity"] = "low"
        low["id"] = "ssh_bruteforce:10.0.0.9"
        critical = copy.deepcopy(raw["alerts"][0])
        critical["severity"] = "critical"
        critical["id"] = "ssh_bruteforce:203.0.113.7"
        raw["alerts"] = [low, critical, raw["alerts"][0]]  # 乱序
        status, d = classify(raw)
        self.assertEqual(status, "ok")
        self.assertEqual([c["severity"] for c in d["candidates"]], ["critical", "medium", "low"])

    def test_illegal_severity_becomes_unknown(self):
        raw = load_base()
        raw["alerts"][0]["severity"] = "SEVERE"
        status, d = classify(raw)
        self.assertEqual(status, "ok")
        self.assertEqual(d["candidates"][0]["severity"], "unknown")
        codes = [w["code"] for w in d["warnings"]]
        self.assertIn("illegal_severity", codes)

    def test_missing_evidence_kept_as_ok(self):
        raw = load_base()
        del raw["alerts"][0]["evidence"]
        status, d = classify(raw)
        self.assertEqual(status, "ok")
        self.assertEqual(d["candidates"][0]["evidence"], {})

    def test_invalid_structure_missing_alerts(self):
        raw = load_base()
        del raw["alerts"]
        status, d = classify(raw)
        self.assertEqual(status, "invalid_structure")
        self.assertTrue(any(e["code"] == "missing_alerts" for e in d["errors"]))

    def test_invalid_structure_alerts_not_list(self):
        raw = load_base()
        raw["alerts"] = "nope"
        status, _ = classify(raw)
        self.assertEqual(status, "invalid_structure")

    def test_invalid_input_alert_without_type(self):
        raw = load_base()
        raw["alerts"] = [{"severity": "high"}]  # 缺 type
        status, d = classify(raw)
        self.assertEqual(status, "invalid_input")
        self.assertTrue(any(e["code"] == "alert_missing_type" for e in d["errors"]))

    def test_malformed_takes_precedence_over_unsupported(self):
        raw = load_base()
        bad = {"severity": "high"}  # 缺 type(损坏)
        unsupported = copy.deepcopy(raw["alerts"][0])
        unsupported["type"] = "port_scan"
        raw["alerts"] = [bad, unsupported]
        status, d = classify(raw)
        self.assertEqual(status, "invalid_input")
        self.assertTrue(d["errors"])

    def test_schema_version_mismatch_warns_but_ok(self):
        raw = load_base()
        raw["schema_version"] = "2.0"
        status, d = classify(raw)
        self.assertEqual(status, "ok")
        self.assertTrue(any(w["code"] == "schema_version_mismatch" for w in d["warnings"]))


class TestHead(unittest.TestCase):
    def test_head_excludes_evidence_and_reasons(self):
        head = extract_head(load_base())
        blob = json.dumps(head, ensure_ascii=False)
        self.assertNotIn("evidence", blob)
        self.assertNotIn("reasons", blob)
        self.assertNotIn("context", blob)
        self.assertEqual(head["alert_summaries"][0]["severity"], "medium")
        self.assertEqual(head["alert_summaries"][0]["source_ip"], "192.168.31.128")


class TestIngestFile(unittest.TestCase):
    def test_read_real_fixture_ok(self):
        res = ingest(os.path.join(FIXTURES, "alert_base.json"))
        self.assertEqual(res["input_status"], "ok")
        self.assertEqual(len(res["candidates"]), 1)
        self.assertIsNotNone(res["raw_alert"])

    def test_missing_input(self):
        res = ingest(os.path.join(FIXTURES, "does_not_exist.json"))
        self.assertEqual(res["input_status"], "missing_input")

    def test_invalid_json(self):
        res = ingest(os.path.join(FIXTURES, "alert_bad.json"))
        self.assertEqual(res["input_status"], "invalid_json")

    def test_empty_file_invalid_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            f.write("   \n")
            path = f.name
        try:
            res = ingest(path)
            self.assertEqual(res["input_status"], "invalid_json")
        finally:
            os.unlink(path)

    def test_top_level_array_invalid_structure(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            f.write("[1, 2, 3]")
            path = f.name
        try:
            res = ingest(path)
            self.assertEqual(res["input_status"], "invalid_structure")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
