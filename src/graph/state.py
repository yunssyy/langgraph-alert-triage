"""LangGraph 图状态定义。

字段职责严格区分:
  tool_log  每次工具调用(名/参/结果)
  findings  调查得到的结构化发现
  citations 被引用的 evidence_key 集合
  trace     路由 + 简短决策摘要 + 工具选择(不含模型完整思维链)
"""
from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict

from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages


class TriageState(TypedDict, total=False):
    # —— 输入 ——
    input_path: str
    raw_alert: dict          # 完整输入(保存,但不放入 Planner 上下文)
    alert_head: dict         # 只含头部信息,给 Planner 用
    input_status: str
    candidates: list
    skipped: list
    warnings: Annotated[list, operator.add]

    # —— 调查过程 ——
    messages: Annotated[list[BaseMessage], add_messages]
    findings: Annotated[list, operator.add]
    tool_log: Annotated[list, operator.add]
    citations: Annotated[list, operator.add]
    trace: Annotated[list, operator.add]

    # —— 控制 ——
    step_count: int
    tool_call_count: int
    status: str              # assessment_status: ok / degraded / invalid_input
    planner_failed: bool     # Planner API 调用失败标记
    fallback_used: bool      # 是否走了规则降级
    errors: Annotated[list, operator.add]

    # —— 结果 ——
    assessment: dict         # 结构化研判(claims + evidence_refs + final_risk ...)
    grounding: dict          # grounding 校验结论(ok/problems/available_evidence)
    result: dict
    report: dict             # 完整 triage 文档(triage.json 内容)
    markdown: str            # 人类可读报告
