"""工具执行守卫:白名单、参数校验、调用上限、超时、去重(纯函数)。

由图节点调用;未知工具/非法参数/超限一律拒绝(不执行)。
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout


def arg_hash(name, args):
    """(工具名, 归一化参数) 的稳定哈希串,用于重复调用检测。"""
    return f"{name}|{json.dumps(args, sort_keys=True, ensure_ascii=False, default=str)}"


def validate_args(name, args):
    """按工具校验参数。返回 (ok, cleaned_args 或 错误说明)。"""
    if not isinstance(args, dict):
        return False, "参数必须是对象"
    if name == "check_ip_reputation":
        ip = args.get("ip")
        if not isinstance(ip, str) or not ip.strip():
            return False, "缺少或非法参数 ip"
        return True, {"ip": ip.strip()}
    if name == "search_security_knowledge":
        q = args.get("query")
        if not isinstance(q, str) or not q.strip():
            return False, "缺少或非法参数 query"
        return True, {"query": q.strip()}
    if name == "analyze_login_pattern":
        aid = args.get("alert_id", "")
        if aid is None:
            aid = ""
        if not isinstance(aid, str):
            return False, "参数 alert_id 必须是字符串"
        return True, {"alert_id": aid}
    return False, f"未知工具:{name}"


def run_with_timeout(fn, args, timeout):
    """在独立线程中执行工具并限时。返回 (ok, result)。"""
    ex = ThreadPoolExecutor(max_workers=1)
    fut = ex.submit(fn.invoke, args)
    try:
        return True, fut.result(timeout=timeout)
    except FutureTimeout:
        return False, {"error": f"工具超时(>{timeout}s)"}
    except Exception as e:
        return False, {"error": f"{type(e).__name__}: {e}"}
    finally:
        ex.shutdown(wait=False)
