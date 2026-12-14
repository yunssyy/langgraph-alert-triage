"""调查工具:analyze_login_pattern。

首版数据边界:只分析 alert.json 中已有的**上游结构化证据**(alerts[].evidence),
不读取、不重新分析原始 SSH 日志。输出明确标注 basis。
"""
from __future__ import annotations


def _int(v):
    try:
        return int(v)
    except Exception:
        return None


def analyze_login_pattern(evidence, basis="upstream_alert_evidence"):
    """基于上游证据做登录行为统计。evidence 缺失时返回 basis=unavailable(不声称做了分析)。"""
    result = {
        "tool": "analyze_login_pattern",
        "basis": basis,
        "note": "基于上游结构化证据的统计,非原始日志级别的行为分析。",
        "metrics": {},
        "evidence_keys": [],
    }
    if not isinstance(evidence, dict) or not evidence:
        result["basis"] = "unavailable"
        result["note"] = "上游未提供结构化证据,无法进行行为分析。"
        return result

    total = _int(evidence.get("total_failures"))
    maxw = _int(evidence.get("max_failures_in_window"))
    window = _int(evidence.get("window_seconds"))
    invalid = _int(evidence.get("invalid_user_count"))
    users = evidence.get("distinct_users")
    users = users if isinstance(users, list) else []
    succ = _int(evidence.get("successful_logins"))
    succ_after = evidence.get("successful_logins_after_failure")
    succ_after = succ_after if isinstance(succ_after, list) else []
    success_after_failure = bool(evidence.get("success_after_failure")) or len(succ_after) > 0

    rate = round(maxw / (window / 60.0), 3) if (window and window > 0 and maxw is not None) else None
    result["metrics"] = {
        "total_failures": total,
        "max_failures_in_window": maxw,
        "window_seconds": window,
        "failure_rate_per_min": rate,
        "invalid_user_count": invalid,
        "distinct_user_count": len(users),
        "successful_logins": succ,
        "success_after_failure": success_after_failure,
    }

    # 稳定证据键(不带值):值由 grounding 通过 facts 单独核验
    result["evidence_keys"] = [
        f"login:{name}"
        for name in ("total_failures", "max_failures_in_window", "invalid_user_count",
                     "successful_logins", "distinct_user_count", "failure_rate_per_min")
        if result["metrics"].get(name) is not None
    ] + ["login:success_after_failure"]
    return result
