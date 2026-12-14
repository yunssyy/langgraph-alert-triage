"""Grounding:结构化 claims + evidence_refs 的确定性校验(纯 Python)。

不采用"结论里所有数字必须出现在工具输出中"作为唯一准则,而是校验:
  1) 每条 claim 至少引用一条证据,且该 evidence_key 真实存在;
  2) claim 的 numeric_facts 必须与证据中的原值一致;
  3) 证据要能支持结论(粗粒度关键词 → 必需证据)。
处置建议(recommended_actions)里的参数数字**不**参与数值校验(它不是 claim)。
"""
from __future__ import annotations

_LOGIN_FACT_NAMES = (
    "total_failures",
    "max_failures_in_window",
    "invalid_user_count",
    "successful_logins",
    "distinct_user_count",
    "failure_rate_per_min",
)

# 允许出现在 numeric_facts 里的键(供回退提示告知模型)
ALLOWED_NUMERIC_KEYS = list(_LOGIN_FACT_NAMES)


def collect_evidence(tool_log):
    """从工具调用日志汇总:可用 evidence_key 集合 + 可核实的数值事实。"""
    available = set()
    facts = {}
    for entry in tool_log or []:
        tool = entry.get("tool")
        result = entry.get("result") or {}
        if tool == "check_ip_reputation":
            key = result.get("evidence_key") or f"reputation:{result.get('ip')}"
            available.add(key)
            if result.get("known"):
                facts[key + ".category"] = result.get("category")
                facts[key + ".threat"] = result.get("threat")
        elif tool == "search_security_knowledge":
            for h in result.get("hits", []) or []:
                if h.get("evidence_key"):
                    available.add(h["evidence_key"])
        elif tool == "analyze_login_pattern":
            for k in result.get("evidence_keys", []) or []:
                available.add(k)
            m = result.get("metrics") or {}
            for name in _LOGIN_FACT_NAMES:
                if m.get(name) is not None:
                    facts[f"login:{name}"] = m[name]
            if "success_after_failure" in m:
                facts["login:success_after_failure"] = m["success_after_failure"]
    return available, facts


def _as_float(v):
    try:
        return float(v)
    except Exception:
        return None


def _has_threat_evidence(available, facts):
    for k in available:
        if k.startswith("reputation:") and facts.get(k + ".threat") in ("medium", "high", "critical"):
            return True
    return False


# 分句符 / 转折连词:否定作用域不跨越它们
_SCOPE_BREAK = ("。", "！", "？", "；", ";", ",", ",", "\n", "但", "而", "却", "然而")


def _negated_before(blob, idx):
    """关键词之前的当前分句内若含否定词,视为否定语境(如'没有任何证据表明...成功登录')。

    窗口边界由**分句符/转折连词**决定(而非固定长度),避免长句长距否定被误判。
    """
    window = blob[max(0, idx - 64):idx]
    cut = -1
    for sep in _SCOPE_BREAK:
        cut = max(cut, window.rfind(sep))
    if cut >= 0:
        window = window[cut + 1:]
    return any(neg in window for neg in ("未", "没", "无", "不", "非", "not", "no"))


def _mentions_positive(blob, keywords):
    """blob 中是否**在非否定语境**下提及任一关键词。"""
    for kw in keywords:
        start = 0
        while True:
            i = blob.find(kw, start)
            if i < 0:
                break
            if not _negated_before(blob, i):
                return True
            start = i + len(kw)
    return False


def check_grounding(assessment, available, facts):
    """返回问题列表;空列表表示通过。"""
    problems = []
    claims = assessment.get("claims") or []
    for i, c in enumerate(claims):
        if not isinstance(c, dict):
            problems.append(f"claim[{i}] 结构非法")
            continue
        refs = c.get("evidence_refs") or []
        if not refs:
            problems.append(f"claim[{i}] 未引用任何证据")
        for r in refs:
            if r not in available:
                problems.append(f"claim[{i}] 引用了不存在的证据:{r}")
        for k, v in (c.get("numeric_facts") or {}).items():
            ks = str(k)
            if ks in facts:                 # 已是完整证据键(如 login:max_failures_in_window)
                fk = ks
            elif ks in _LOGIN_FACT_NAMES:   # 裸名缩写,归一到 login: 前缀
                fk = f"login:{ks}"
            else:                           # 无法对应到任何证据
                fk = None
            if fk is None:
                problems.append(f"claim[{i}] 无法核实的数值:{k}={v}")
            elif _as_float(v) is None or _as_float(v) != _as_float(facts[fk]):
                problems.append(f"claim[{i}] 数值与证据不一致:{k}={v}(证据={facts[fk]})")

    blob = (assessment.get("conclusion") or "") + " " + " ".join(
        (c.get("text") or "") for c in claims if isinstance(c, dict)
    )
    if _mentions_positive(blob, ("情报命中", "已知恶意", "已知扫描", "威胁情报", "命中情报")):
        if not _has_threat_evidence(available, facts):
            problems.append("结论提及情报命中/已知恶意,但缺少对应的 reputation 证据(未命中情报不算)")
    if _mentions_positive(blob, ("成功登录", "已被攻破", "登录成功", "攻破成功")):
        if facts.get("login:successful_logins") in (None, 0) and not facts.get("login:success_after_failure"):
            problems.append("结论提及成功登录/被攻破,但缺少对应的登录证据")

    return problems
