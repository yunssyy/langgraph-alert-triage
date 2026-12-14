"""阶段 3/4 图测试:LangGraph 图骨架 + assess/grounding,多 FakeLLM 脚本。

用假 LLM 驱动全图,零 API 成本;断言 trace 顺序 / tool_log / step_count / 状态。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fake_llms.fake_llm import FakeLLM, assess, final, tool_call  # noqa: E402

from src.graph.builder import build_graph  # noqa: E402
from src.ingest.alert_ingest import ingest  # noqa: E402
from src.tools.registry import make_tools  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
FIX_OK = os.path.join(FIXTURES, "alert_base.json")
FIX_BAD = os.path.join(FIXTURES, "alert_bad.json")


def node_seq(out):
    return [t["node"] for t in out.get("trace", [])]


def run(llm, tools, path=FIX_OK, max_steps=6):
    return build_graph(llm, tools, max_steps=max_steps).invoke({"input_path": path, "messages": []})


class TestGraph(unittest.TestCase):
    def setUp(self):
        res = ingest(FIX_OK)
        self.tools = make_tools(res["candidates"])

    def test_two_tools_then_final(self):
        llm = FakeLLM(
            responses=[
                tool_call("check_ip_reputation", {"ip": "192.168.31.128"}, "t1"),
                tool_call("analyze_login_pattern", {"alert_id": "ssh_bruteforce:192.168.31.128"}, "t2"),
                final("完成调查"),
            ],
            structured=[assess(final_risk="medium", claims=[
                {"text": "来源为内网地址", "evidence_refs": ["reputation:192.168.31.128"]},
                {"text": "窗口内失败 8 次", "evidence_refs": ["login:max_failures_in_window"],
                 "numeric_facts": {"max_failures_in_window": 8}},
            ])],
        )
        out = run(llm, self.tools)
        self.assertEqual(out["input_status"], "ok")
        self.assertEqual(out["status"], "ok")
        self.assertEqual([l["tool"] for l in out["tool_log"]],
                         ["check_ip_reputation", "analyze_login_pattern"])
        self.assertEqual(out["step_count"], 3)
        self.assertEqual(node_seq(out), ["ingest", "initial_assess", "planner", "tools",
                                         "planner", "tools", "planner", "assess", "grounding", "finalize", "render"])
        self.assertEqual(out["result"]["final_risk"], "medium")
        self.assertIn("reputation:192.168.31.128", out["result"]["citations"])

    def test_immediate_final_no_tools(self):
        llm = FakeLLM(responses=[final("信息已足够")], structured=[assess(claims=[])])
        out = run(llm, self.tools)
        self.assertEqual(out["tool_log"], [])
        self.assertEqual(node_seq(out), ["ingest", "initial_assess", "planner", "assess", "grounding", "finalize", "render"])
        self.assertEqual(out["status"], "ok")

    def test_max_steps_forces_finalize(self):
        llm = FakeLLM(responses=[tool_call("check_ip_reputation", {"ip": "8.8.8.8"}, f"t{i}") for i in range(10)],
                      structured=[assess(claims=[])])
        out = run(llm, self.tools, max_steps=2)
        self.assertLessEqual(out["step_count"], 2)
        self.assertEqual(len(out["tool_log"]), 2)
        self.assertEqual(node_seq(out)[-1], "render")

    def test_unknown_tool_refused_without_crash(self):
        llm = FakeLLM(responses=[tool_call("rm_rf", {"path": "/"}, "t1"), final("结束")],
                      structured=[assess(claims=[])])
        out = run(llm, self.tools)
        self.assertFalse(out["tool_log"][0]["ok"])
        self.assertIn("未知工具", out["tool_log"][0]["result"]["error"])
        self.assertEqual(node_seq(out)[-1], "render")

    def test_tool_returning_invalid_still_ok(self):
        llm = FakeLLM(responses=[tool_call("check_ip_reputation", {"ip": "not-an-ip"}, "t1"), final("结束")],
                      structured=[assess(claims=[])])
        out = run(llm, self.tools)
        self.assertTrue(out["tool_log"][0]["ok"])
        self.assertFalse(out["tool_log"][0]["result"]["valid"])

    def test_invalid_input_direct_finalize(self):
        out = run(FakeLLM([]), [], path=FIX_BAD)
        self.assertEqual(out["input_status"], "invalid_json")
        self.assertEqual(out["status"], "invalid_input")
        self.assertEqual(node_seq(out), ["ingest", "finalize", "render"])

    def test_assess_accepts_pydantic_object(self):
        # 覆盖真实 LLM 路径:with_structured_output 返回 Pydantic 对象(而非 dict)
        from src.graph.schema import Assessment
        llm = FakeLLM(responses=[final("done")],
                      structured=[Assessment(final_risk="medium", conclusion="ok", claims=[])])
        out = run(llm, self.tools)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["result"]["final_risk"], "medium")

    def test_prompt_exposes_only_header(self):
        # 约束:Planner 初始上下文只含告警头部;即使 state 里有完整 raw_alert 也不得泄漏证据
        from src.graph.prompts import render_system_prompt
        state = {
            "alert_head": {"alert_id": "x", "overall_risk": "medium",
                           "alert_summaries": [{"id": "a", "type": "ssh_bruteforce",
                                                "severity": "medium", "title": "t", "source_ip": "1.2.3.4"}]},
            "raw_alert": {"alerts": [{"evidence": {"total_failures": 16, "max_failures_in_window": 8}}]},
        }
        out = render_system_prompt(state)
        self.assertIn("1.2.3.4", out)
        self.assertNotIn("evidence", out)
        self.assertNotIn("total_failures", out)
        self.assertNotIn("max_failures_in_window", out)

    def test_scenario_trajectories_differ(self):
        scripts = [
            ([tool_call("search_security_knowledge", {"query": "ssh 加固"}, "a"), final("A")], [assess(claims=[])]),
            ([tool_call("check_ip_reputation", {"ip": "192.168.31.128"}, "b"),
              tool_call("search_security_knowledge", {"query": "fail2ban"}, "c"), final("B")], [assess(claims=[])]),
            ([final("C")], [assess(claims=[])]),
        ]
        results = []
        for resp, struct in scripts:
            out = run(FakeLLM(resp, struct), self.tools)
            results.append((tuple(node_seq(out)), len(out["tool_log"])))
        self.assertEqual(len(set(results)), 3)
        self.assertEqual([n for _, n in results], [1, 2, 0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
