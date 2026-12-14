"""阶段 4 单测:grounding 结构化 claims + evidence_refs 校验(含纯函数与图级)。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from langchain_core.messages import HumanMessage  # noqa: E402

from fake_llms.fake_llm import FakeLLM, assess, final, tool_call  # noqa: E402

from src.graph.builder import build_graph  # noqa: E402
from src.ingest.alert_ingest import ingest  # noqa: E402
from src.rules.grounding import check_grounding, collect_evidence  # noqa: E402
from src.tools.registry import make_tools  # noqa: E402

FIX_OK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "alert_base.json")
ALERT_ID = "ssh_bruteforce:192.168.31.128"


def sample_log():
    return [
        {"tool": "check_ip_reputation", "args": {}, "ok": True, "result": {
            "ip": "192.168.31.128", "known": True, "category": "internal",
            "threat": "low", "evidence_key": "reputation:192.168.31.128"}},
        {"tool": "analyze_login_pattern", "args": {}, "ok": True, "result": {
            "metrics": {"total_failures": 16, "max_failures_in_window": 8, "invalid_user_count": 16,
                        "successful_logins": 0, "distinct_user_count": 1, "failure_rate_per_min": 1.6,
                        "success_after_failure": False},
            "evidence_keys": ["login:success_after_failure", "login:max_failures_in_window",
                              "login:total_failures", "login:invalid_user_count",
                              "login:successful_logins", "login:distinct_user_count",
                              "login:failure_rate_per_min"]}},
        {"tool": "search_security_knowledge", "args": {}, "ok": True, "result": {
            "hits": [{"id": "kb-ssh-bruteforce", "evidence_key": "kb:kb-ssh-bruteforce"}]}},
    ]


class TestCollectEvidence(unittest.TestCase):
    def test_keys_and_facts(self):
        available, facts = collect_evidence(sample_log())
        self.assertIn("reputation:192.168.31.128", available)
        self.assertIn("login:max_failures_in_window", available)
        self.assertIn("kb:kb-ssh-bruteforce", available)
        self.assertEqual(facts["login:max_failures_in_window"], 8)
        self.assertEqual(facts["reputation:192.168.31.128.threat"], "low")


class TestCheckGrounding(unittest.TestCase):
    def setUp(self):
        self.available, self.facts = collect_evidence(sample_log())

    def test_empty_claims_pass(self):
        self.assertEqual(check_grounding({"claims": []}, self.available, self.facts), [])

    def test_missing_refs(self):
        p = check_grounding({"claims": [{"text": "x", "evidence_refs": []}]}, self.available, self.facts)
        self.assertTrue(any("未引用" in s for s in p))

    def test_nonexistent_ref(self):
        p = check_grounding({"claims": [{"text": "x", "evidence_refs": ["login:nope"]}]},
                            self.available, self.facts)
        self.assertTrue(any("不存在的证据" in s for s in p))

    def test_numeric_mismatch(self):
        c = {"text": "x", "evidence_refs": ["login:max_failures_in_window"],
             "numeric_facts": {"max_failures_in_window": 99}}
        p = check_grounding({"claims": [c]}, self.available, self.facts)
        self.assertTrue(any("不一致" in s for s in p))

    def test_numeric_match_ok(self):
        c = {"text": "x", "evidence_refs": ["login:max_failures_in_window"],
             "numeric_facts": {"max_failures_in_window": 8}}
        self.assertEqual(check_grounding({"claims": [c]}, self.available, self.facts), [])

    def test_unverifiable_numeric(self):
        c = {"text": "x", "evidence_refs": ["reputation:192.168.31.128"],
             "numeric_facts": {"made_up": 42}}
        p = check_grounding({"claims": [c]}, self.available, self.facts)
        self.assertTrue(any("无法核实的数值" in s for s in p))

    def test_keyword_requires_evidence(self):
        # 结论称"命中情报",但证据里 reputation 的 threat=low(未达 medium)
        p = check_grounding({"conclusion": "命中威胁情报", "claims": []}, self.available, self.facts)
        self.assertTrue(any("reputation 证据" in s for s in p))

    def test_negated_success_phrase_ok(self):
        # 否定语境不应被当成阳性主张(如"未发现失败后成功登录")
        self.assertEqual(
            check_grounding({"conclusion": "未发现失败后成功登录,暂未判定已攻破", "claims": []},
                            self.available, self.facts), [])

    def test_negated_intel_phrase_ok(self):
        self.assertEqual(
            check_grounding({"conclusion": "该来源未命中威胁情报", "claims": []},
                            self.available, self.facts), [])

    def test_negated_long_phrase_ok(self):
        # 长距否定(否定词离关键词较远)也应识别
        self.assertEqual(
            check_grounding({"conclusion": "没有证据表明存在成功登录", "claims": []},
                            self.available, self.facts), [])

    def test_negated_very_long_phrase_ok(self):
        # 同分句内很长的否定(>16 字符)也要识别(窗口按分句符截断,不再死卡长度)
        self.assertEqual(
            check_grounding({"conclusion": "我们没有任何证据能够证明该来源曾经出现过成功登录",
                             "claims": []}, self.available, self.facts), [])

    def test_contrast_resets_negation(self):
        # 转折词之后不算否定语境:"没有失败,但存在成功登录" 应视为阳性主张
        p = check_grounding({"conclusion": "没有失败,但存在成功登录", "claims": []},
                            self.available, self.facts)
        self.assertTrue(any("登录证据" in s for s in p))

    def test_remediation_numbers_not_flagged(self):
        a = {"conclusion": "建议加固", "claims": [],
             "recommended_actions": ["设置 MaxAuthTries=3", "bantime=600"]}
        self.assertEqual(check_grounding(a, self.available, self.facts), [])


class TestGroundingInGraph(unittest.TestCase):
    def setUp(self):
        res = ingest(FIX_OK)
        self.tools = make_tools(res["candidates"])

    def _run_graph(self, llm, max_steps=6):
        return build_graph(llm, self.tools, max_steps=max_steps).invoke({"input_path": FIX_OK, "messages": []})

    def _grounding_count(self, out):
        return sum(1 for t in out["trace"] if t["node"] == "grounding")

    def test_bad_citation_sent_back_then_ok(self):
        llm = FakeLLM(
            responses=[final("先给结论"), final("补充后结论")],
            structured=[
                assess(claims=[{"text": "x", "evidence_refs": ["login:max_failures_in_window"]}]),  # 该证据不存在
                assess(claims=[]),
            ],
        )
        out = self._run_graph(llm)
        self.assertEqual(self._grounding_count(out), 2)   # 被打回一次
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["result"]["grounding_problems"], [])

    def test_numeric_mismatch_sent_back(self):
        llm = FakeLLM(
            responses=[tool_call("analyze_login_pattern", {"alert_id": ALERT_ID}, "t1"), final("done")],
            structured=[
                assess(claims=[{"text": "失败 99 次", "evidence_refs": ["login:max_failures_in_window"],
                                "numeric_facts": {"max_failures_in_window": 99}}]),
                assess(claims=[]),
            ],
        )
        out = self._run_graph(llm)
        self.assertEqual(self._grounding_count(out), 2)
        blob = " ".join(str(getattr(m, "content", "")) for m in out["messages"])
        self.assertIn("不一致", blob)
        self.assertEqual(out["status"], "ok")

    def test_grounding_exhausts_to_rule_fallback(self):
        # 始终无法 grounding 且步数耗尽 → 走规则降级(degraded,且仍产出结论/建议)
        always_bad = assess(claims=[{"text": "x", "evidence_refs": ["login:max_failures_in_window"]}])
        llm = FakeLLM(responses=[final("a"), final("b"), final("c")],
                      structured=[always_bad, always_bad, always_bad])
        out = self._run_graph(llm, max_steps=2)
        self.assertEqual(out["status"], "degraded")
        self.assertTrue(out["result"]["rule_based"])
        self.assertTrue(out["result"]["conclusion"])
        self.assertTrue(out["result"]["recommended_actions"])

    def test_remediation_numbers_not_flagged_in_graph(self):
        llm = FakeLLM(responses=[final("done")],
                      structured=[assess(claims=[], actions=["MaxAuthTries=3", "bantime=600"])])
        out = self._run_graph(llm)
        self.assertEqual(out["status"], "ok")

    def test_feedback_lists_keys_and_records_error(self):
        # 回退提示(HumanMessage)必须列出可用证据键与允许数值键,并把失败原因记入 errors
        llm = FakeLLM(
            responses=[tool_call("check_ip_reputation", {"ip": "192.168.31.128"}, "t1"), final("a"), final("b")],
            structured=[assess(claims=[{"text": "x", "evidence_refs": ["reputation:NOPE"]}]), assess(claims=[])],
        )
        out = self._run_graph(llm)
        human = " ".join(m.content for m in out["messages"] if isinstance(m, HumanMessage))
        self.assertIn("可引用的 evidence_refs", human)
        self.assertIn("reputation:192.168.31.128", human)   # 可用键清单(仅在回喂消息里)
        self.assertIn("max_failures_in_window", human)       # 允许的数值键
        self.assertTrue(any(e.get("code") == "grounding_failed" for e in out.get("errors", [])))


if __name__ == "__main__":
    unittest.main(verbosity=2)
