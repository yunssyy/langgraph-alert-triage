"""阶段 5 单测:工具执行守卫(白名单/参数/上限/超时/去重)。"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from langchain_core.messages import AIMessage  # noqa: E402

from fake_llms.fake_llm import FakeLLM, assess, final, tool_call  # noqa: E402

from src.graph.builder import build_graph  # noqa: E402
from src.ingest.alert_ingest import ingest  # noqa: E402
from src.tools import guard as g  # noqa: E402
from src.tools.registry import make_tools  # noqa: E402

FIX_OK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "alert_base.json")


class TestValidateArgs(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(g.validate_args("check_ip_reputation", {"ip": "1.2.3.4"}), (True, {"ip": "1.2.3.4"}))
        self.assertEqual(g.validate_args("search_security_knowledge", {"query": "x"}), (True, {"query": "x"}))
        self.assertEqual(g.validate_args("analyze_login_pattern", {}), (True, {"alert_id": ""}))

    def test_invalid(self):
        for name, args in [("check_ip_reputation", {"ip": ""}), ("check_ip_reputation", {}),
                           ("search_security_knowledge", {"query": "  "}),
                           ("analyze_login_pattern", {"alert_id": 5}), ("rm_rf", {})]:
            ok, _ = g.validate_args(name, args)
            self.assertFalse(ok, f"{name} {args} 应判非法")


class TestGuardInGraph(unittest.TestCase):
    def setUp(self):
        res = ingest(FIX_OK)
        self.tools = make_tools(res["candidates"])

    def _run(self, llm, guard=None, max_steps=6):
        return build_graph(llm, self.tools, max_steps=max_steps, guard=guard).invoke(
            {"input_path": FIX_OK, "messages": []})

    def kinds(self, out):
        return [l["kind"] for l in out["tool_log"]]

    def test_per_turn_limit(self):
        calls = [tool_call("check_ip_reputation", {"ip": f"10.0.0.{i}"}, f"t{i}") for i in range(5)]
        llm = FakeLLM([AIMessage(content="", tool_calls=[c.tool_calls[0] for c in calls]), final("done")],
                      [assess(claims=[])])
        out = self._run(llm, guard={"per_turn": 2})
        self.assertEqual(self.kinds(out)[:2], ["executed", "executed"])
        self.assertEqual(self.kinds(out)[2:], ["refused_per_turn"] * 3)

    def test_total_limit_across_turns(self):
        resp = [tool_call("check_ip_reputation", {"ip": "10.0.0.1"}, "a"),
                tool_call("check_ip_reputation", {"ip": "10.0.0.2"}, "b"),
                tool_call("check_ip_reputation", {"ip": "10.0.0.3"}, "c"),
                final("done")]
        out = self._run(FakeLLM(resp, [assess(claims=[])]), guard={"total": 2})
        self.assertEqual(self.kinds(out), ["executed", "executed", "refused_total"])

    def test_dedup_reuses_result(self):
        resp = [tool_call("check_ip_reputation", {"ip": "10.0.0.1"}, "a"),
                tool_call("check_ip_reputation", {"ip": "10.0.0.1"}, "b"),
                final("done")]
        out = self._run(FakeLLM(resp, [assess(claims=[])]))
        self.assertEqual(self.kinds(out), ["executed", "deduped"])
        self.assertEqual(out["tool_call_count"], 1)

    def test_invalid_args_refused(self):
        resp = [tool_call("search_security_knowledge", {"query": ""}, "a"), final("done")]
        out = self._run(FakeLLM(resp, [assess(claims=[])]))
        self.assertEqual(self.kinds(out), ["invalid_args"])

    def test_unknown_tool_refused(self):
        resp = [tool_call("drop_table", {}, "a"), final("done")]
        out = self._run(FakeLLM(resp, [assess(claims=[])]))
        self.assertEqual(self.kinds(out), ["refused_unknown"])

    def test_tool_timeout(self):
        class SlowTool:
            name = "check_ip_reputation"

            def invoke(self, args):
                time.sleep(0.3)
                return {"ok": True}

        llm = FakeLLM([tool_call("check_ip_reputation", {"ip": "10.0.0.1"}, "a"), final("done")],
                      [assess(claims=[])])
        out = build_graph(llm, [SlowTool()], guard={"timeout": 0.01}).invoke(
            {"input_path": FIX_OK, "messages": []})
        self.assertEqual(self.kinds(out), ["timeout"])
        self.assertIn("超时", out["tool_log"][0]["result"]["error"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
