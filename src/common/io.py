"""通用 IO:JSON 多态加载与写盘。

供 ingest 状态机使用。所有降级状态与项目二输入的 7 态保持一致。
"""
import json
from pathlib import Path


def load_json(path):
    """读取并解析 JSON 文件。

    返回 (obj, status):
      - ok                 解析成功且顶层为对象
      - missing_input      文件不存在 / 不可读
      - invalid_json       空文件或 JSON 语法错误
      - invalid_structure  顶层不是对象
    """
    p = Path(path)
    if not p.exists() or not p.is_file():
        return None, "missing_input"
    try:
        text = p.read_text(encoding="utf-8")
    except Exception:
        return None, "missing_input"
    if not text.strip():
        return None, "invalid_json"
    try:
        obj = json.loads(text)
    except Exception:
        return None, "invalid_json"
    if not isinstance(obj, dict):
        return None, "invalid_structure"
    return obj, "ok"


def write_json(path, obj, indent=2):
    """写 JSON 文件(UTF-8,ensure_ascii=False)。失败抛异常,由调用方决定如何处理。"""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=indent, ensure_ascii=False) + "\n", encoding="utf-8")


def write_text(path, text):
    """写文本文件(UTF-8)。"""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
