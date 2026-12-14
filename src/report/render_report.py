"""研判报告渲染:纯字符串模板(无第三方)。

- build_report(state) -> dict  生成结构化 triage 文档(供写 triage.json)
- render_markdown(doc) -> str  生成人类可读 Markdown(供写 triage.md)
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0"

_STATUS_NOTE = {
    "ok": "调查完成,结论均有证据支撑",
    "degraded": "降级:模型不可用或证据校验未通过,已用规则研判(见下)",
    "invalid_input": "输入不可用,未做研判",
}

_INTEL_CLASS_LABEL = {
    "real": "真实情报",
    "simulated": "模拟情报",
    "simulated_example": "模拟情报(保留示例地址)",
    "internal": "内网地址",
    "miss": "未命中情报库",
}


def _now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def classify_intel(r):
    """把一条情报查询结果归入四类:real / simulated / internal / miss。"""
    if r.get("known"):
        if r.get("category") == "internal":
            return "internal"
        src = r.get("source")
        if src in ("real", "live", "production"):
            return "real"
        return "simulated_example" if r.get("reserved_example") else "simulated"
    if r.get("address_scope") == "rfc1918":
        return "internal"
    return "miss"


def _errors_for_doc(state, status):
    """最终状态为 ok 时,把已解决的 grounding 失败标记 resolved,避免下游以 errors 非空误判。"""
    out = []
    for e in state.get("errors") or []:
        e2 = dict(e)
        if e2.get("code") == "grounding_failed" and status == "ok":
            e2["resolved"] = True
        out.append(e2)
    return out


def _upstream_risk(state):
    cands = state.get("candidates") or []
    if cands:
        return cands[0].get("severity")
    return (state.get("alert_head") or {}).get("overall_risk")


def _source_alert(state):
    cands = state.get("candidates") or []
    head = state.get("alert_head") or {}
    if cands:
        c = cands[0]
        return {"alert_id": c.get("id"), "type": c.get("type"), "category": c.get("category"),
                "fingerprint": c.get("fingerprint"), "source_ip": c.get("source_ip"),
                "upstream_severity": c.get("severity"), "title": c.get("title")}
    return {"alert_id": None, "type": None, "category": None, "fingerprint": None,
            "source_ip": None, "upstream_severity": head.get("overall_risk"), "title": None}


def _intel_items(state):
    items = []
    for e in state.get("tool_log") or []:
        if e.get("tool") == "check_ip_reputation" and e.get("ok"):
            r = e.get("result") or {}
            items.append({
                "ip": r.get("ip"), "known": r.get("known"), "category": r.get("category"),
                "threat": r.get("threat"), "source": r.get("source"),
                "reserved_example": r.get("reserved_example"),
                "address_scope": r.get("address_scope"),
                "classification": classify_intel(r), "note": r.get("note"),
            })
    return items


def _process_summary(state):
    tool_log = state.get("tool_log") or []
    counts = {}
    for e in tool_log:
        counts[e.get("tool")] = counts.get(e.get("tool"), 0) + 1
    calls = "、".join(f"{k}×{v}" for k, v in counts.items()) or "未调用工具"
    grounding = state.get("grounding") or {}
    if state.get("fallback_used"):
        gtxt = "未通过(已规则降级)"
    else:
        gtxt = "通过" if grounding.get("ok") else "未通过"
    return (f"Agent 共 {state.get('step_count', 0)} 步决策,调用工具:{calls};"
            f"证据引用校验(grounding):{gtxt}。")


def build_report(state):
    result = state.get("result") or {}
    input_status = state.get("input_status") or result.get("input_status")
    status = result.get("status") or state.get("status") or "unknown"
    src = _source_alert(state)
    doc = {
        "schema_version": SCHEMA_VERSION,
        "triage_id": str(uuid.uuid4()),
        "generated_at": _now_iso(),
        "source": {"system": "langgraph-alert-triage", "alert_file": state.get("input_path")},
        "input_status": input_status,
        "assessment_status": status,
        "status_note": _STATUS_NOTE.get(status, ""),
        "source_alert": src,
        "upstream_risk": _upstream_risk(state),
        "final_risk": result.get("final_risk", "unknown"),
        "risk_change": result.get("risk_change", "unchanged"),
        "conclusion": result.get("conclusion", ""),
        "claims": result.get("claims", []),
        "reasons": result.get("reasons", []),
        "citations": result.get("citations", []),
        "rule_based": bool(result.get("rule_based")),
        "grounding_problems": result.get("grounding_problems", []),
        "investigations": state.get("tool_log") or [],
        "process_summary": _process_summary(state),
        "recommended_actions": result.get("recommended_actions", []),
        "intel": {
            "items": _intel_items(state),
            "legend": "本地情报均为 simulated(模拟);保留地址段(TEST-NET)仅作示例,非真实情报;未命中(miss)不等于安全。",
        },
        "trace": state.get("trace") or [],
        "errors": _errors_for_doc(state, status),
        "warnings": state.get("warnings") or [],
        "usage": state.get("usage") or {"api_calls": 0, "failures": 0, "total_tokens": 0},
    }
    return doc


def _cell(s):
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def render_markdown(doc):
    lines = []
    add = lines.append
    add("# 安全告警研判报告\n")
    add(f"- 生成时间:{doc['generated_at']}")
    add(f"- 输入文件:{doc['source'].get('alert_file')}")
    add(f"- 调查状态:**{doc['assessment_status']}** —— {doc.get('status_note','')}")
    sa = doc["source_alert"]
    add(f"- 原始告警:{sa.get('alert_id')}(类型 {sa.get('type')})")
    add(f"- 上游风险:{doc.get('upstream_risk')}")
    add(f"- 最终研判风险:**{doc.get('final_risk')}**({doc.get('risk_change')})")
    add("")

    if doc["assessment_status"] == "invalid_input":
        add("> 输入不可用,本报告未做研判。\n")
    elif doc["assessment_status"] == "degraded":
        add("> 本报告为**降级研判**(模型不可用或证据校验未通过),结论以规则/上游证据为准。\n")
        errs = [e for e in (doc.get("errors") or []) if e.get("code") == "grounding_failed"]
        if errs:
            add("> 校验未通过原因(节选):")
            for e in errs[:1]:
                for p in (e.get("problems") or [])[:5]:
                    add(f">   - {p}")
            add("")

    add("## 一、研判结论\n")
    add(doc.get("conclusion") or "(无)\n")

    add("\n## 二、研判依据\n")
    claims = doc.get("claims") or []
    if claims:
        for i, c in enumerate(claims, 1):
            refs = c.get("evidence_refs") or []
            add(f"{i}. {c.get('text','')}  _(引用:{', '.join(refs) or '无'})_")
    elif doc.get("reasons"):
        for r in doc["reasons"]:
            add(f"- {r}")
    else:
        add("(无)")
    add("")

    add("\n## 三、调查过程\n")
    add(doc.get("process_summary", ""))
    inv = doc.get("investigations") or []
    if inv:
        add("\n| 工具 | 结果摘要 | 状态 |")
        add("|---|---|---|")
        for e in inv:
            res = e.get("result") or {}
            if isinstance(res, dict):
                res = dict(res)               # 浅拷贝,避免就地修改原 tool_log
                res.pop("evidence_keys", None)  # 仅在摘要里省略,不动原始数据
            summary = _tool_summary(e.get("tool"), res)
            add(f"| {_cell(e.get('tool'))} | {_cell(summary)} | {_cell(e.get('kind'))} |")
    add("")

    add("\n## 四、来源情报分类\n")
    items = (doc.get("intel") or {}).get("items") or []
    if items:
        add("| IP | 判定 | 威胁 | 说明 |")
        add("|---|---|---|---|")
        for it in items:
            add(f"| {_cell(it.get('ip'))} | {_cell(_INTEL_CLASS_LABEL.get(it.get('classification'), it.get('classification')))} "
                f"| {_cell(it.get('threat'))} | {_cell(it.get('note'))} |")
        add("")
    add(doc.get("intel", {}).get("legend", ""))

    add("\n## 五、处置建议\n")
    actions = doc.get("recommended_actions") or []
    if actions:
        for a in actions:
            add(f"- {a}")
    else:
        add("(无)")
    add("")

    add("\n## 六、调查轨迹\n")
    for i, t in enumerate(doc.get("trace") or [], 1):
        add(f"{i}. `{t.get('node')}` — {t.get('detail','')}")
    add("")

    add("\n## 七、边界与说明\n")
    add("- 本系统**只输出调查结论与建议,不自动执行任何处置**(不封禁 IP、不改防火墙/SSH)。")
    add("- 情报来源为**本地模拟**库(见第四节图例);未命中情报不等于无风险。")
    add("- `degraded` 表示模型不可用或证据校验未通过,已用规则/上游证据降级研判;`invalid_input` 表示输入不可用。")
    add("")
    return "\n".join(lines)


def _tool_summary(tool, res):
    if not isinstance(res, dict):
        return str(res)[:120]
    if tool == "check_ip_reputation":
        return f"ip={res.get('ip')} known={res.get('known')} threat={res.get('threat')} scope={res.get('address_scope')}"
    if tool == "search_security_knowledge":
        hits = res.get("hits") or []
        return f"命中 {len(hits)} 条:" + ",".join(h.get("id", "") for h in hits[:3])
    if tool == "analyze_login_pattern":
        m = res.get("metrics") or {}
        return (f"basis={res.get('basis')} max_window={m.get('max_failures_in_window')} "
                f"invalid={m.get('invalid_user_count')} success_after={m.get('success_after_failure')}")
    return str(res)[:120]
