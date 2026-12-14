"""阶段 7 单测:入口 run_triage 落盘与兜底(用 FakeLLM,零 API 成本)。"""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import run_agent  # noqa: E402

from fake_llms.fake_llm import FailingLLM, FakeLLM, assess, final, tool_call  # noqa: E402

from src.ingest.alert_ingest import ingest  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures")
FIX_OK = os.path.join(FIX, "alert_base.json")
FIX_BAD = os.path.join(FIX, "alert_bad.json")


class TestRunAgent(unittest.TestCase):
    def test_writes_files_grounded(self):
        tmp = tempfile.mkdtemp()
        llm = FakeLLM(
            responses=[tool_call("check_ip_reputation", {"ip": "192.168.31.128"}, "t1"), final("done")],
            structured=[assess(final_risk="medium", conclusion="中风险",
                               claims=[{"text": "内网来源", "evidence_refs": ["reputation:192.168.31.128"]}])],
        )
        doc, md = run_agent.run_triage(FIX_OK, tmp, llm=llm, config={})
        self.assertEqual(doc["assessment_status"], "ok")
        for f in ("triage.json", "triage.md", "triage_trace.json", "usage.json"):
            self.assertTrue(os.path.exists(os.path.join(tmp, f)), f)
        with open(os.path.join(tmp, "triage.json"), encoding="utf-8") as fh:
            j = json.load(fh)
        self.assertEqual(j["final_risk"], "medium")
        self.assertIn("usage", j)
        self.assertEqual(j["source_alert"]["alert_id"], "ssh_bruteforce:192.168.31.128")

    def test_api_failure_writes_degraded(self):
        tmp = tempfile.mkdtemp()
        doc, _ = run_agent.run_triage(FIX_OK, tmp, llm=FailingLLM(), config={})
        self.assertEqual(doc["assessment_status"], "degraded")
        self.assertTrue(doc["rule_based"])
        self.assertTrue(os.path.exists(os.path.join(tmp, "triage.md")))

    def test_bad_input_writes_invalid(self):
        tmp = tempfile.mkdtemp()
        doc, _ = run_agent.run_triage(FIX_BAD, tmp, llm=FakeLLM([]), config={})
        self.assertEqual(doc["assessment_status"], "invalid_input")

    def test_entry_fallback_produces_degraded_report(self):
        res = ingest(FIX_OK)
        doc, md = run_agent._entry_fallback(res, FIX_OK, "GraphRecursionError")
        self.assertEqual(doc["assessment_status"], "degraded")
        self.assertTrue(doc["rule_based"])
        self.assertIn("入口兜底", doc["conclusion"])
        self.assertIn("# 安全告警研判报告", md)


if __name__ == "__main__":
    unittest.main(verbosity=2)
