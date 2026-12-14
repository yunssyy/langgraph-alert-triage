"""调查工具:search_security_knowledge —— 检索本地安全知识库。

纯标准库实现(分词 + 轻量 TF-IDF),不引入向量库。
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_KB_PATH = _ROOT / "data" / "knowledge_base.jsonl"

_ASCII_RE = re.compile(r"[a-z0-9_]+")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]+")


def tokenize(text):
    """拉丁词按整词、CJK 按二元组(bigram)切分,避免单字造成的误命中。标准库实现。"""
    text = (text or "").lower()
    tokens = _ASCII_RE.findall(text)
    for run in _CJK_RE.findall(text):
        if len(run) == 1:
            tokens.append(run)
        else:
            tokens.extend(run[i:i + 2] for i in range(len(run) - 1))
    return tokens


def load_knowledge(path=DEFAULT_KB_PATH):
    entries = []
    p = Path(path)
    if not p.exists():
        return entries
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            e = json.loads(line)
        except Exception:
            continue
        if isinstance(e, dict) and e.get("id"):
            entries.append(e)
    return entries


def _doc_tokens(entry):
    tags = entry.get("tags", [])
    tags_text = " ".join(tags) if isinstance(tags, list) else str(tags)
    return Counter(tokenize(" ".join([entry.get("title", ""), entry.get("text", ""), tags_text])))


def search_security_knowledge(query, kb_path=DEFAULT_KB_PATH, top_k=3):
    """返回与 query 最相关的知识条目。未命中时 hits 为空(不编造)。"""
    entries = load_knowledge(kb_path)
    result = {"tool": "search_security_knowledge", "query": query, "hits": [], "note": ""}
    if not entries:
        result["note"] = "知识库为空或缺失"
        return result

    q_tokens = set(tokenize(query))
    if not q_tokens:
        result["note"] = "查询为空"
        return result

    docs = [_doc_tokens(e) for e in entries]
    df = Counter()
    for toks in docs:
        for t in set(toks):
            df[t] += 1
    n = len(entries)

    scored = []
    for e, toks in zip(entries, docs):
        score = 0.0
        for t in q_tokens:
            if t in toks:
                idf = math.log((n + 1) / (df[t] + 1)) + 1.0
                score += idf * (1.0 + math.log(1 + toks[t]))
        if score > 0:
            scored.append((score, e))
    scored.sort(key=lambda x: x[0], reverse=True)

    result["hits"] = [
        {
            "id": e.get("id"),
            "title": e.get("title", ""),
            "text": e.get("text", ""),
            "tags": e.get("tags", []),
            "score": round(score, 4),
            "evidence_key": f"kb:{e.get('id')}",
        }
        for score, e in scored[:top_k]
    ]
    if not result["hits"]:
        result["note"] = "未命中知识库"
    return result
