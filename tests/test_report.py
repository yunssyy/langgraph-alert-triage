"""阶段 6 单测:研判报告渲染(JSON 文档 + Markdown,含情报分类与边界说明)。"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fake_llms.fake_llm import FailingLLM, FakeLLM, assess, final, tool_call  # noqa: E402

from src.graph.builder import build_graph  # noqa: E402
from src.ingest.alert_ingest import ingest  # noqa: E402
from src.report.render_report import build_report, classify_intel, render_markdown  # noqa: E402
from src.tools.registry import make_tools  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
FIX_OK = os.path.join(FIXTURES, "alert_base.json")
ALERT_ID = "ssh_bruteforce:192.168.31.128"


class TestClassifyIntel(unittest.TestCase):
    def test_categories(self):
        self.assertEqual(classify_intel({"known": True, "category": "internal", "source": "simulated"}), "internal")
        self.assertEqual(classify_intel({"known": True, "source": "simulated", "reserved_example": True}), "simulated_example")
        self.assertEqual(classify_intel({"known": True, "source": "simulated"}), "simulated")
        self.assertEqual(classify_intel({"known": True, "source": "real"}), "real")
        self.assertEqual(classify_intel({"known": False, "address_scope": "rfc1918"}), "internal")
        self.assertEqual(classify_intel({"known": False, "address_scope": "public"}), "miss")


class TestReportFromGraph(unittest.TestCase):
    def setUp(self):
        res = ingest(FIX_OK)
        self.tools = make_tools(res["candidates"])

    def _grounded_run(self):
        llm = FakeLLM(
            responses=[tool_call("check_ip_reputation", {"ip": "192.168.31.128"}, "t1"),
                       tool_call("search_security_knowledge", {"query": "ssh 暴力破解 加固"}, "t2"),
                       final("完成")],
            structured=[assess(final_risk="medium", conclusion="中风险的 SSH 暴力破解嫌疑",
                               claims=[{"text": "来源为内网地址", "evidence_refs": ["reputation:192.168.31.128"]}],
                               actions=["加固 sshd", "考虑 fail2ban"])],
        )
        return build_graph(llm, self.tools).invoke({"input_path": FIX_OK, "messages": []})

    def test_json_document_fields(self):
        out = self._grounded_run()
        doc = out["report"]
        self.assertEqual(doc["schema_version"], "1.0")
        self.assertTrue(doc["triage_id"])
        self.assertEqual(doc["assessment_status"], "ok")
        self.assertEqual(doc["source_alert"]["alert_id"], ALERT_ID)
        self.assertEqual(doc["source_alert"]["type"], "ssh_bruteforce")
        self.assertEqual(doc["final_risk"], "medium")
        self.assertEqual(doc["upstream_risk"], "medium")
        self.assertEqual(doc["conclusion"], "中风险的 SSH 暴力破解嫌疑")
        self.assertTrue(doc["claims"])
        self.assertTrue(doc["recommended_actions"])
        self.assertEqual(len(doc["investigations"]), 2)
        self.assertTrue(doc["process_summary"])
        self.assertTrue(doc["trace"])
        self.assertFalse(doc["rule_based"])
        # 情报分类存在且为内网
        cls = [it["classification"] for it in doc["intel"]["items"]]
        self.assertIn("internal", cls)
        # 可 JSON 序列化
        json.dumps(doc, ensure_ascii=False)

    def test_markdown_sections(self):
        out = self._grounded_run()
        md = out["markdown"]
        for title in ["# 安全告警研判报告", "## 一、研判结论", "## 二、研判依据",
                      "## 三、调查过程", "## 四、来源情报分类", "## 五、处置建议",
                      "## 六、调查轨迹", "## 七、边界与说明"]:
            self.assertIn(title, md)
        self.assertIn("内网地址", md)           # 情报分类标签
        self.assertIn("不自动执行任何处置", md)  # 安全边界

    def test_build_report_preserves_tool_log(self):
        # build_report 不得就地修改原 tool_log(否则 evidence_keys 会从落盘 JSON 丢失)
        llm = FakeLLM(
            responses=[tool_call("analyze_login_pattern", {"alert_id": ALERT_ID}, "t1"), final("done")],
            structured=[assess(claims=[{"text": "窗口内失败 8 次", "evidence_refs": ["login:max_failures_in_window"],
                                        "numeric_facts": {"max_failures_in_window": 8}}])],
        )
        out = build_graph(llm, self.tools).invoke({"input_path": FIX_OK, "messages": []})
        entry = [e for e in out["tool_log"] if e["tool"] == "analyze_login_pattern"][0]
        self.assertIn("evidence_keys", entry["result"])
        rep = [e for e in out["report"]["investigations"] if e["tool"] == "analyze_login_pattern"][0]
        self.assertIn("evidence_keys", rep["result"])

    def test_degraded_markdown_lists_reasons(self):
        always_bad = assess(claims=[{"text": "x", "evidence_refs": ["login:max_failures_in_window"]}])
        llm = FakeLLM(responses=[final("a"), final("b"), final("c")],
                      structured=[always_bad, always_bad, always_bad])
        out = build_graph(llm, self.tools, max_steps=2).invoke({"input_path": FIX_OK, "messages": []})
        self.assertEqual(out["report"]["assessment_status"], "degraded")
        self.assertIn("校验未通过原因", out["markdown"])

    def test_recovered_grounding_errors_marked_resolved(self):
        llm = FakeLLM(responses=[final("a"), final("b")],
                      structured=[assess(claims=[{"text": "x", "evidence_refs": ["login:nope"]}]),
                                  assess(claims=[])])
        out = build_graph(llm, self.tools).invoke({"input_path": FIX_OK, "messages": []})
        self.assertEqual(out["report"]["assessment_status"], "ok")
        gf = [e for e in out["report"]["errors"] if e.get("code") == "grounding_failed"]
        self.assertTrue(gf and all(e.get("resolved") for e in gf))

    def test_no_alerts_report(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump({"schema_version": "1.1", "alerts": []}, f)
            path = f.name
        try:
            out = build_graph(FakeLLM([]), []).invoke({"input_path": path, "messages": []})
            doc = out["report"]
            self.assertEqual(doc["input_status"], "no_alerts")
            self.assertEqual(doc["assessment_status"], "ok")
            self.assertIn("no_alerts", doc["conclusion"])
            self.assertIn("## 七、边界与说明", out["markdown"])
        finally:
            os.unlink(path)

    def test_degraded_report_flags(self):
        res = ingest(FIX_OK)
        tools = make_tools(res["candidates"])
        out = build_graph(FailingLLM(), tools).invoke({"input_path": FIX_OK, "messages": []})
        doc = out["report"]
        self.assertEqual(doc["assessment_status"], "degraded")
        self.assertTrue(doc["rule_based"])
        self.assertIn("降级", render_markdown(doc))
        # 降级路径不应有伪造的 claims
        self.assertEqual(doc["claims"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
