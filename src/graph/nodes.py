"""图节点实现。

固定节点:ingest、initial_assess、finalize。
Planner:调用大模型(含 API 失败兜底)。
tools:执行模型请求的工具调用,经 guard 守卫(白名单/参数/上限/超时/去重)。
assess:结构化输出 claims + evidence_refs。
grounding:纯 Python 校验 claims。
rule_fallback:模型不可用/grounding 耗尽时的规则降级研判。
"""
from __future__ import annotations

import json

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from src.graph import prompts
from src.graph.schema import Assessment
from src.ingest import alert_ingest
from src.rules.fallback import build_rule_assessment
from src.rules.grounding import ALLOWED_NUMERIC_KEYS, check_grounding, collect_evidence
from src.report.render_report import build_report, render_markdown
from src.tools import guard as guard_mod

ASSESS_SYSTEM = (
    "你已完成调查。请**只依据调查工具返回的证据**输出结构化研判。\n"
    "重要:claims 的 evidence_refs 必须是工具返回结果里出现过的 evidence_key,且**逐字照抄**"
    "(例如 'reputation:192.168.31.128'、'login:max_failures_in_window'、'kb:kb-ssh-bruteforce')。\n"
    "numeric_facts 的键只能取:" + "、".join(ALLOWED_NUMERIC_KEYS) + ",值必须与工具返回一致。\n"
    "不得断言缺乏证据支持的结论(如没有成功登录证据时,不要声称'已被攻破'或'成功登录')。\n"
    "处置建议写在 recommended_actions(其中的参数数字不必引用证据)。"
)


def ingest_node(state):
    res = alert_ingest.ingest(state["input_path"])
    return {
        "raw_alert": res["raw_alert"],
        "alert_head": res["alert_head"],
        "input_status": res["input_status"],
        "candidates": res["candidates"],
        "skipped": res["skipped"],
        "warnings": res["warnings"],
        "errors": res["errors"],
        "trace": [{"node": "ingest", "detail": f"input_status={res['input_status']}",
                   "candidates": len(res["candidates"])}],
    }


def initial_assess_node(state):
    head = state.get("alert_head") or {}
    return {
        "findings": [{"kind": "initial_risk", "value": head.get("overall_risk")}],
        "trace": [{"node": "initial_assess", "detail": f"upstream overall_risk={head.get('overall_risk')}"}],
    }


def make_planner_node(llm_bound):
    def planner_node(state):
        sys = SystemMessage(content=prompts.render_system_prompt(state))
        try:
            resp = llm_bound.invoke([sys] + list(state.get("messages") or []))
        except Exception as e:  # API 失败 → 转规则降级,不中断
            return {
                "errors": [{"code": "planner_api_error", "message": f"{type(e).__name__}: {e}"}],
                "planner_failed": True,
                "trace": [{"node": "planner", "detail": "API 调用失败,转规则降级"}],
            }
        step = state.get("step_count", 0) + 1
        has_calls = bool(getattr(resp, "tool_calls", None))
        return {
            "messages": [resp],
            "step_count": step,
            "trace": [{"node": "planner", "step": step,
                       "detail": "请求调用工具" if has_calls else "转入结构化研判"}],
        }
    return planner_node


def make_tools_node(tool_map, guard=None):
    g = guard or {}
    allowlist = set(g.get("allowlist") or list(tool_map.keys()))
    per_turn = int(g.get("per_turn", 3))
    total = int(g.get("total", 10))
    timeout = float(g.get("timeout", 15))

    def tools_node(state):
        msgs = state.get("messages") or []
        last = msgs[-1] if msgs else None
        tool_calls = list(getattr(last, "tool_calls", None) or [])

        prior = {}
        for e in (state.get("tool_log") or []):
            if e.get("ok") and e.get("result") is not None:
                prior[guard_mod.arg_hash(e.get("tool"), e.get("args") or {})] = e["result"]

        executed = int(state.get("tool_call_count", 0))
        seen_local = {}
        out_msgs, logs, trace = [], [], []

        for idx, tc in enumerate(tool_calls):
            name = tc.get("name")
            args = tc.get("args") or {}
            tid = tc.get("id")
            h = guard_mod.arg_hash(name, args)

            if name not in allowlist:
                result, ok, kind = {"error": f"未知工具:{name}"}, False, "refused_unknown"
            elif idx >= per_turn:
                result, ok, kind = {"error": f"超出单轮工具调用上限({per_turn})"}, False, "refused_per_turn"
            elif h in prior or h in seen_local:
                result = prior[h] if h in prior else seen_local[h]
                ok, kind = True, "deduped"
            elif executed >= total:
                result, ok, kind = {"error": f"超出全程工具调用上限({total})"}, False, "refused_total"
            else:
                valid, cleaned = guard_mod.validate_args(name, args)
                if not valid:
                    result, ok, kind = {"error": cleaned}, False, "invalid_args"
                else:
                    ok, result = guard_mod.run_with_timeout(tool_map[name], cleaned, timeout)
                    kind = "executed" if ok else ("timeout" if "超时" in str(result.get("error", "")) else "error")
                    executed += 1
                    if ok:
                        seen_local[h] = result

            out_msgs.append(ToolMessage(content=json.dumps(result, ensure_ascii=False), tool_call_id=tid))
            logs.append({"tool": name, "args": args, "ok": ok, "kind": kind, "result": result})
            trace.append({"node": "tools", "detail": f"{name}:{kind}", "ok": ok, "tool": name})

        return {"messages": out_msgs, "tool_log": logs, "tool_call_count": executed, "trace": trace}
    return tools_node


def make_assess_node(llm):
    structured = llm.with_structured_output(Assessment)

    def assess_node(state):
        head = state.get("alert_head") or {}
        sys = SystemMessage(content=ASSESS_SYSTEM + "\n\n告警头部:\n" + json.dumps(head, ensure_ascii=False))
        out = structured.invoke([sys] + list(state.get("messages") or []))
        if hasattr(out, "model_dump"):
            assessment = out.model_dump()
        elif isinstance(out, dict):
            assessment = out
        else:
            assessment = {}
        return {"assessment": assessment, "trace": [{"node": "assess", "detail": "生成结构化研判"}]}
    return assess_node


def grounding_node(state):
    assessment = state.get("assessment") or {}
    available, facts = collect_evidence(state.get("tool_log") or [])
    problems = check_grounding(assessment, available, facts)
    ok = not problems
    out = {
        "grounding": {"ok": ok, "problems": problems, "available_evidence": sorted(available)},
        "trace": [{"node": "grounding", "detail": "grounded" if ok else f"{len(problems)} 处未 grounding",
                   "ok": ok}],
    }
    if ok:
        used = sorted({r for c in assessment.get("claims", []) if isinstance(c, dict)
                       for r in (c.get("evidence_refs") or [])})
        out["citations"] = used
    else:
        feedback = (
            "你的结构化研判未通过证据校验,必须修正后重做:\n- " + "\n- ".join(problems) +
            "\n\n可引用的 evidence_refs 只能逐字取自:" + json.dumps(sorted(available), ensure_ascii=False) +
            "\nnumeric_facts 的键只能取自:" + json.dumps(ALLOWED_NUMERIC_KEYS, ensure_ascii=False) +
            "\n提示:不要断言需要你尚未取得的证据支持的结论。"
        )
        out["messages"] = [HumanMessage(content=feedback)]
        out["errors"] = [{"code": "grounding_failed", "problems": problems,
                          "conclusion": assessment.get("conclusion", "")}]
    return out


def rule_fallback_node(state):
    assessment = build_rule_assessment(state)
    return {
        "assessment": assessment,
        "fallback_used": True,
        "status": "degraded",
        "grounding": {"ok": False, "problems": [], "rule_based": True,
                      "note": "模型不可用或 grounding 耗尽,已用规则降级研判"},
        "trace": [{"node": "rule_fallback", "detail": "规则降级研判"}],
    }


def finalize_node(state):
    input_status = state.get("input_status")
    base = {
        "input_status": input_status,
        "step_count": state.get("step_count", 0),
        "tool_calls": len(state.get("tool_log") or []),
        "tool_log": state.get("tool_log") or [],
    }

    if input_status != "ok":
        status = "ok" if input_status == "no_alerts" else "invalid_input"
        conclusion = ("上游未产生告警(no_alerts),无可研判告警。"
                      if input_status == "no_alerts"
                      else f"输入不可用(input_status={input_status}),未做研判。")
        result = {**base, "status": status, "final_risk": "unknown", "risk_change": "unchanged",
                  "conclusion": conclusion, "claims": [], "recommended_actions": [],
                  "citations": [], "rule_based": False}
        return {"status": status, "result": result,
                "trace": [{"node": "finalize", "detail": f"status={status}"}]}

    assessment = state.get("assessment") or {}
    grounding = state.get("grounding") or {}
    rule_based = bool(state.get("fallback_used"))
    status = "degraded" if (rule_based or not grounding.get("ok")) else "ok"
    result = {
        **base,
        "status": status,
        "final_risk": assessment.get("final_risk", "unknown"),
        "risk_change": assessment.get("risk_change", "unchanged"),
        "conclusion": assessment.get("conclusion", ""),
        "claims": assessment.get("claims", []),
        "reasons": assessment.get("reasons", []),
        "recommended_actions": assessment.get("recommended_actions", []),
        "citations": state.get("citations") or [],
        "rule_based": rule_based,
        "grounding_problems": grounding.get("problems", []),
    }
    return {"status": status, "result": result,
            "trace": [{"node": "finalize", "detail": f"status={status}"}]}


def render_node(state):
    doc = build_report(state)
    return {"report": doc, "markdown": render_markdown(doc),
            "trace": [{"node": "render", "detail": "生成 JSON + Markdown 报告"}]}
