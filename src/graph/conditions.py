"""条件边:决定节点流向(体现动态决策)。"""
from __future__ import annotations


def route_after_ingest(state):
    """输入可用则进入调查;no_alerts/invalid 直接收尾(不伪装成正常研判)。"""
    return "initial_assess" if state.get("input_status") == "ok" else "finalize"


def route_after_planner(state):
    """API 失败 → 规则降级;要调工具 → tools;否则 → 结构化研判(assess)。"""
    if state.get("planner_failed"):
        return "rule_fallback"
    msgs = state.get("messages") or []
    last = msgs[-1] if msgs else None
    return "tools" if getattr(last, "tool_calls", None) else "assess"


def route_after_tools(state, max_steps):
    """工具返回后:达到步数上限则直接去研判,否则回 Planner 继续调查。"""
    return "assess" if state.get("step_count", 0) >= max_steps else "planner"


def route_after_grounding(state, max_steps):
    """grounding 通过 → 收尾;步数耗尽仍不过 → 规则降级;否则回 Planner 补充调查。"""
    grounding = state.get("grounding") or {}
    if grounding.get("ok"):
        return "finalize"
    if state.get("step_count", 0) >= max_steps:
        return "rule_fallback"
    return "planner"
