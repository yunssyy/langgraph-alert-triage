"""阶段 5 单测:规则降级研判(等级映射/升降级/API 失败兜底)。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fake_llms.fake_llm import FailingLLM  # noqa: E402

from src.graph.builder import build_graph  # noqa: E402
from src.ingest.alert_ingest import ingest  # noqa: E402
from src.rules.fallback import build_rule_assessment  # noqa: E402
from src.tools.registry import make_tools  # noqa: E402

FIX_OK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "alert_base.json")


def state_of(sev, evidence, indicators):
    return {"candidates": [{"severity": sev, "evidence": evidence, "indicators": indicators,
                            "source_ip": "192.168.31.128"}], "alert_head": {}}


class TestRuleAssessment(unittest.TestCase):
    def test_success_after_failure_upgrades(self):
        a = build_rule_assessment(state_of("medium", {"successful_logins_after_failure": ["u"]}, {}))
        self.assertEqual(a["final_risk"], "high")
        self.assertEqual(a["risk_change"], "upgraded")

    def test_high_maxw_upgrades(self):
        a = build_rule_assessment(state_of("medium", {"max_failures_in_window": 12}, {}))
        self.assertEqual(a["final_risk"], "high")
        self.assertEqual(a["risk_change"], "upgraded")

    def test_no_upgrade_evidence_keeps_upstream(self):
        a = build_rule_assessment(state_of("medium", {"max_failures_in_window": 8}, {}))
        self.assertEqual(a["final_risk"], "medium")
        self.assertEqual(a["risk_change"], "unchanged")

    def test_low_stays_low(self):
        a = build_rule_assessment(state_of("low", {}, {}))
        self.assertEqual(a["final_risk"], "low")

    def test_no_candidates_falls_back_to_head(self):
        a = build_rule_assessment({"candidates": [], "alert_head": {"overall_risk": "medium"}})
        self.assertEqual(a["final_risk"], "medium")


class TestFallbackInGraph(unittest.TestCase):
    def test_api_failure_degrades_with_report(self):
        res = ingest(FIX_OK)
        tools = make_tools(res["candidates"])
        out = build_graph(FailingLLM(), tools).invoke({"input_path": FIX_OK, "messages": []})
        self.assertEqual(out["status"], "degraded")
        self.assertTrue(out["result"]["rule_based"])
        self.assertEqual(out["result"]["final_risk"], "medium")   # 上游 medium,无升级证据(maxw=8<10)
        self.assertTrue(out["result"]["conclusion"])
        self.assertTrue(out["result"]["recommended_actions"])
        seq = [t["node"] for t in out["trace"]]
        self.assertIn("planner", seq)
        self.assertIn("rule_fallback", seq)
        self.assertEqual(seq[-1], "render")
        self.assertTrue(any(e["code"] == "planner_api_error" for e in out.get("errors", [])))


if __name__ == "__main__":
    unittest.main(verbosity=2)
