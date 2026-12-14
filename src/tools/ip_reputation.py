"""调查工具:check_ip_reputation —— 查询本地(模拟)IP 情报库。

安全约定:绝不编造情报。未命中即 known=false。
所有库内情报均为 source=simulated(模拟),保留地址段标 reserved_example。
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INTEL_PATH = _ROOT / "data" / "ip_intel.jsonl"

# 显式列出,避免依赖 CPython 中 is_private 把保留段/环回也算作 private 的行为
_RFC1918_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _load_intel(path):
    entries = {}
    p = Path(path)
    if not p.exists():
        return entries
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        ip = obj.get("ip")
        if ip:
            entries[str(ip)] = obj
    return entries


def _scope(ip_obj):
    if ip_obj.version == 4:
        if any(ip_obj in net for net in _DOC_NETS):
            return "documentation"      # TEST-NET-1/2/3:文档保留示例
        if any(ip_obj in net for net in _RFC1918_NETS):
            return "rfc1918"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_link_local:
        return "link_local"
    if ip_obj.is_unspecified:
        return "unspecified"
    if ip_obj.is_reserved:
        return "reserved"
    if ip_obj.is_private:
        return "private_other"
    return "public"


def check_ip_reputation(ip, intel_path=DEFAULT_INTEL_PATH):
    """查询来源 IP 的情报。返回结构化结果(含 evidence_key)。"""
    result = {
        "tool": "check_ip_reputation",
        "ip": ip,
        "valid": False,
        "known": False,
        "category": None,
        "threat": None,
        "tags": [],
        "source": None,
        "reserved_example": False,
        "address_scope": None,
        "note": "",
        "evidence_key": f"reputation:{ip}",
    }
    try:
        ip_obj = ipaddress.ip_address(ip)
    except Exception:
        result["note"] = f"非法 IP:{ip!r}"
        return result

    result["valid"] = True
    result["address_scope"] = _scope(ip_obj)

    entry = _load_intel(intel_path).get(str(ip_obj))
    if entry:
        result.update({
            "known": True,
            "category": entry.get("category"),
            "threat": entry.get("threat"),
            "tags": entry.get("tags", []),
            "source": entry.get("source", "simulated"),
            "reserved_example": bool(entry.get("reserved_example", False)),
            "note": entry.get("note", ""),
        })
        return result

    if result["address_scope"] == "rfc1918":
        result["note"] = "内网/私网地址,未命中本地情报库"
    else:
        result["note"] = "未命中本地(模拟)情报库,无情报"
    return result
