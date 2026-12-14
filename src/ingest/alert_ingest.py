"""项目一 alert.json 的摄入与分类(输入状态机)。

输入状态(input_status)7 态:
  ok                 至少一条受支持的告警
  no_alerts          alerts 为空数组(合法的"无告警"结果,不当坏数据)
  unsupported_alert  有告警但都不是受支持类型(如非 ssh_bruteforce)
  missing_input      文件不存在 / 不可读
  invalid_json       非法 JSON / 空文件
  invalid_structure  顶层结构不符(缺 alerts 或 alerts 非数组)
  invalid_input      结构像本 schema 但告警项内容不可用(缺 type 等)

首版受支持类型:{"ssh_bruteforce"}

本模块为纯逻辑(除 ingest() 读文件外),便于单测。
"""
from __future__ import annotations

from src.common.io import load_json

SUPPORTED_TYPES = {"ssh_bruteforce"}
VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": -1}


def _blank():
    return {"warnings": [], "errors": [], "candidates": [], "skipped": []}


def _norm_severity(value):
    v = value.strip().lower() if isinstance(value, str) else ""
    return v if v in VALID_SEVERITIES else "unknown"


def _normalize(index, alert, warnings):
    sev_raw = alert.get("severity")
    sev = _norm_severity(sev_raw)
    if sev == "unknown" and sev_raw is not None:
        warnings.append({
            "code": "illegal_severity",
            "message": f"告警[{index}] severity={sev_raw!r} 非法,记 unknown",
        })
    reasons = alert.get("reasons")
    evidence = alert.get("evidence")
    indicators = alert.get("indicators")
    actions = alert.get("recommended_actions")
    return {
        "index": index,
        "id": alert.get("id") or f"{alert.get('type')}:{alert.get('source_ip', '?')}",
        "fingerprint": alert.get("fingerprint"),
        "type": alert.get("type"),
        "category": alert.get("category"),
        "severity": sev,
        "severity_raw": sev_raw,
        "title": alert.get("title") or "",
        "detected_at": alert.get("detected_at") or "",
        "source_ip": alert.get("source_ip"),
        "reasons": reasons if isinstance(reasons, list) else [],
        "evidence": evidence if isinstance(evidence, dict) else {},
        "indicators": indicators if isinstance(indicators, dict) else {},
        "recommended_actions": actions if isinstance(actions, list) else [],
    }


def classify(raw):
    """对已解析的顶层对象分类,返回 (status, details)。

    details 恒含 warnings / errors / candidates / skipped。
    """
    if not isinstance(raw, dict):
        d = _blank()
        d["errors"].append({"code": "not_object", "message": "顶层不是对象"})
        return "invalid_structure", d

    if "alerts" not in raw:
        d = _blank()
        d["errors"].append({"code": "missing_alerts", "message": "缺少 alerts 字段"})
        return "invalid_structure", d

    alerts = raw.get("alerts")
    if not isinstance(alerts, list):
        d = _blank()
        d["errors"].append({"code": "alerts_not_list", "message": "alerts 不是数组"})
        return "invalid_structure", d

    d = _blank()

    schema_version = raw.get("schema_version")
    if schema_version is not None and schema_version != "1.1":
        d["warnings"].append({
            "code": "schema_version_mismatch",
            "message": f"schema_version={schema_version!r},期望 '1.1'",
        })

    if len(alerts) == 0:
        return "no_alerts", d

    for i, a in enumerate(alerts):
        if not isinstance(a, dict):
            d["errors"].append({"code": "alert_not_object", "message": f"告警[{i}] 不是对象"})
            continue
        atype = a.get("type")
        if not isinstance(atype, str) or not atype:
            d["errors"].append({"code": "alert_missing_type", "message": f"告警[{i}] 缺少 type"})
            continue
        if atype not in SUPPORTED_TYPES:
            d["skipped"].append({"index": i, "type": atype, "reason": "unsupported_type"})
            continue
        d["candidates"].append(_normalize(i, a, d["warnings"]))

    if d["candidates"]:
        d["candidates"].sort(key=lambda c: (-_SEVERITY_RANK[c["severity"]], c["detected_at"]))
        return "ok", d
    # 无可用候选:数据损坏(malformed)优先判 invalid_input,其次才是"类型不支持"
    if d["errors"]:
        return "invalid_input", d
    if d["skipped"]:
        return "unsupported_alert", d
    return "invalid_input", d


def extract_head(raw):
    """抽取只含"头部"的信息(不含 evidence/reasons/context),供 Planner 初始上下文使用。"""
    if not isinstance(raw, dict):
        return {}
    alerts = raw.get("alerts") if isinstance(raw.get("alerts"), list) else []
    summaries = []
    for a in alerts:
        if not isinstance(a, dict):
            continue
        summaries.append({
            "id": a.get("id"),
            "type": a.get("type"),
            "severity": _norm_severity(a.get("severity")),
            "title": a.get("title") or "",
            "source_ip": a.get("source_ip"),
        })
    return {
        "alert_id": raw.get("alert_id"),
        "generated_at": raw.get("generated_at"),
        "schema_version": raw.get("schema_version"),
        "host": raw.get("host") if isinstance(raw.get("host"), dict) else {},
        "overall_risk": raw.get("overall_risk"),
        "counts": raw.get("counts") if isinstance(raw.get("counts"), dict) else {},
        "alert_summaries": summaries,
    }


def ingest(path):
    """读取并分类 alert.json,返回规范化结果字典。

    键:input_status / source_file / raw_alert / alert_head / candidates / skipped / warnings / errors
    """
    raw, load_status = load_json(path)
    if load_status != "ok":
        return {
            "input_status": load_status,
            "source_file": str(path),
            "raw_alert": None,
            "alert_head": {},
            "candidates": [],
            "skipped": [],
            "warnings": [],
            "errors": [{"code": load_status, "message": f"读取输入失败:{load_status}"}],
        }
    status, details = classify(raw)
    return {
        "input_status": status,
        "source_file": str(path),
        "raw_alert": raw,
        "alert_head": extract_head(raw),
        "candidates": details["candidates"],
        "skipped": details["skipped"],
        "warnings": details["warnings"],
        "errors": details["errors"],
    }
