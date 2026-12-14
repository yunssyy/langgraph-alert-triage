"""构建并编译 LangGraph 图。

ok 路径:ingest → initial_assess → planner ⇄ tools → assess → grounding →(未过回 planner)→ finalize
降级:planner API 失败 / grounding 强制耗尽 → rule_fallback → finalize
非 ok 输入:ingest → finalize(invalid_input / no_alerts)。
"""
from __future__ import annotations

from functools import partial

from langgraph.graph import END, START, StateGraph

from src.graph import conditions, nodes
from src.graph.state import TriageState

DEFAULT_MAX_STEPS = 6
DEFAULT_GUARD = {"per_turn": 3, "total": 10, "timeout": 15}


def build_graph(llm, tools=None, max_steps=DEFAULT_MAX_STEPS, guard=None):
    tools = tools or []
    tool_map = {t.name: t for t in tools}
    guard_cfg = dict(DEFAULT_GUARD)
    guard_cfg.update(guard or {})
    llm_bound = llm.bind_tools(tools) if tools else llm

    g = StateGraph(TriageState)
    g.add_node("ingest", nodes.ingest_node)
    g.add_node("initial_assess", nodes.initial_assess_node)
    g.add_node("planner", nodes.make_planner_node(llm_bound))
    g.add_node("tools", nodes.make_tools_node(tool_map, guard_cfg))
    g.add_node("assess", nodes.make_assess_node(llm))
    g.add_node("grounding", nodes.grounding_node)
    g.add_node("rule_fallback", nodes.rule_fallback_node)
    g.add_node("finalize", nodes.finalize_node)
    g.add_node("render", nodes.render_node)

    g.add_edge(START, "ingest")
    g.add_conditional_edges(
        "ingest", conditions.route_after_ingest,
        {"initial_assess": "initial_assess", "finalize": "finalize"},
    )
    g.add_edge("initial_assess", "planner")
    g.add_conditional_edges(
        "planner", conditions.route_after_planner,
        {"tools": "tools", "assess": "assess", "rule_fallback": "rule_fallback"},
    )
    g.add_conditional_edges(
        "tools", partial(conditions.route_after_tools, max_steps=max_steps),
        {"planner": "planner", "assess": "assess"},
    )
    g.add_edge("assess", "grounding")
    g.add_conditional_edges(
        "grounding", partial(conditions.route_after_grounding, max_steps=max_steps),
        {"finalize": "finalize", "planner": "planner", "rule_fallback": "rule_fallback"},
    )
    g.add_edge("rule_fallback", "finalize")
    g.add_edge("finalize", "render")
    g.add_edge("render", END)

    return g.compile()
