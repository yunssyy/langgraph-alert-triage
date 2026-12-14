"""把 3 个调查工具包装成 LangChain 工具(供 Agent 自主选择)。

analyze_login_pattern 需要当前告警的证据,故按本次 ingest 结果构建(闭包注入),
模型只需给出可选 alert_id。
"""
from __future__ import annotations

from langchain_core.tools import tool

from src.tools.ip_reputation import check_ip_reputation as _ip
from src.tools.knowledge import search_security_knowledge as _kb
from src.tools.login_pattern import analyze_login_pattern as _lp

TOOL_NAMES = ["check_ip_reputation", "search_security_knowledge", "analyze_login_pattern"]


def make_tools(candidates, allowlist=None):
    """基于本次候选告警构建调查工具。allowlist 为 None 时用全部 3 个。"""
    allow = set(allowlist or TOOL_NAMES)
    ev_by_id = {c["id"]: c.get("evidence", {}) for c in candidates}
    default_ev = candidates[0].get("evidence", {}) if candidates else {}
    tools = []

    if "check_ip_reputation" in allow:
        @tool
        def check_ip_reputation(ip: str) -> dict:
            """查询来源 IP 的本地(模拟)情报。参数 ip 为 IPv4/IPv6 地址字符串。"""
            return _ip(ip)
        tools.append(check_ip_reputation)

    if "search_security_knowledge" in allow:
        @tool
        def search_security_knowledge(query: str) -> dict:
            """检索本地安全知识库。参数 query 为关键词(如 ssh 暴力破解 加固)。"""
            return _kb(query)
        tools.append(search_security_knowledge)

    if "analyze_login_pattern" in allow:
        @tool
        def analyze_login_pattern(alert_id: str = "") -> dict:
            """基于上游证据分析 SSH 登录行为。参数 alert_id 可选;缺省分析主告警。"""
            ev = ev_by_id.get(alert_id, default_ev) if alert_id else default_ev
            return _lp(ev)
        tools.append(analyze_login_pattern)

    return tools
