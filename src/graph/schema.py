"""规划/研判的结构化输出 schema。

assess 节点用 `llm.with_structured_output(Assessment)` 产出;随后由 grounding 校验。
"""
from typing import Literal

from pydantic import BaseModel, Field


class Claim(BaseModel):
    text: str
    evidence_refs: list[str] = Field(default_factory=list)
    numeric_facts: dict[str, float] = Field(default_factory=dict)


class Assessment(BaseModel):
    final_risk: Literal["critical", "high", "medium", "low", "info", "unknown"] = "unknown"
    risk_change: Literal["unchanged", "upgraded", "downgraded"] = "unchanged"
    conclusion: str = ""
    claims: list[Claim] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
