"""规则降级研判:大模型不可用 / grounding 耗尽时,用纯 Python 规则产出结果。

原则:保留上游风险等级,仅在**存在明确证据**时升级;不伪装成正常研判(状态记 degraded)。
"""
from __future__ import annotations

_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": -1}


def _rank(sev):
    return _RANK.get(sev, -1)


def _as_num(v):
    try:
        return float(v)
    except Exception:
        return None


def build_rule_assessment(state):
    cands = state.get("candidates") or []
    head = state.get("alert_head") or {}
    if cands:
        upstream = cands[0].get("severity") or "unknown"
        ev = cands[0].get("evidence") or {}
        ind = cands[0].get("indicators") or {}
        src_ip = cands[0].get("source_ip")
    else:
        upstream = head.get("overall_risk") or "unknown"
        ev, ind, src_ip = {}, {}, None

    final = upstream
    reasons = []

    success_after = (bool(ind.get("success_after_failure"))
                     or bool(ev.get("success_after_failure"))
                     or bool(ev.get("successful_logins_after_failure")))
    maxw = _as_num(ev.get("max_failures_in_window", ind.get("failed_in_window")))

    if success_after:
        reasons.append("存在'失败后成功登录'线索")
        if _rank(final) < _rank("high"):
            final = "high"
            reasons.append("据此升为 high(需人工核实,不断言已攻破)")
    if maxw is not None and maxw >= 10 and _rank(final) < _rank("high"):
        final = "high"
        reasons.append(f"窗口内失败 {maxw:.0f} 次(≥10),升为 high")
    if not reasons:
        reasons.append(f"未发现需升级的明确证据,保留上游等级({upstream})")

    if _rank(final) > _rank(upstream):
        change = "upgraded"
    elif _rank(final) < _rank(upstream):
        change = "downgraded"
    else:
        change = "unchanged"

    return {
        "final_risk": final,
        "risk_change": change,
        "conclusion": f"[规则降级研判] 来源 {src_ip} 的 SSH 暴力破解告警,综合上游证据判定为 {final}。",
        "claims": [],
        "reasons": reasons,
        "recommended_actions": [
            "人工核对来源 IP 是否可信,确认是否存在未授权的成功登录",
            "在授权范围内考虑部署 fail2ban,按阈值自动封禁多次失败的来源",
            "加固 sshd:降低 MaxAuthTries、禁用密码登录改用密钥、禁止 root 直接登录",
        ],
    }
