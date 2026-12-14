"""从 .env 读取中转站配置并构建 ChatOpenAI。

约定:API Key 只放在 VM 家目录的 ~/.proj2.env(不进共享盘)。
本地开发时也可在项目根放 .env 作为回退。
"""
import os
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[2]


def candidate_env_files():
    """按优先级返回候选 .env 路径(VM 家目录优先)。"""
    return [
        Path.home() / ".proj2.env",
        _PROJECT_ROOT / ".env",
    ]


def load_env():
    """加载可用的 .env(不覆盖已存在的环境变量)。返回实际加载的文件列表。"""
    loaded = []
    try:
        from dotenv import load_dotenv
    except Exception:
        return loaded
    for f in candidate_env_files():
        if f.exists():
            load_dotenv(f, override=False)
            loaded.append(str(f))
    return loaded


def describe_env():
    """返回配置概览(不泄露密钥本身)。"""
    base = (os.environ.get("BASE_URL") or "").strip()
    key = (os.environ.get("API_KEY") or "").strip()
    model = (os.environ.get("MODEL_NAME") or "").strip()
    return {
        "base_url": base,
        "api_key_set": bool(key),
        "model": model or "(未设置,将回退 gpt-4o-mini)",
        "ready": bool(base and key),
        "env_files": [str(f) for f in candidate_env_files() if f.exists()],
    }


def build_llm(temperature=None):
    """构建 ChatOpenAI。temperature 为 None 时用 0。"""
    load_env()
    from langchain_openai import ChatOpenAI

    base = os.environ.get("BASE_URL")
    key = os.environ.get("API_KEY")
    if not base or not key:
        raise RuntimeError("缺少 BASE_URL / API_KEY,请在 ~/.proj2.env 配置")
    model = os.environ.get("MODEL_NAME") or "gpt-4o-mini"
    return ChatOpenAI(
        base_url=base,
        api_key=key,
        model=model,
        temperature=0 if temperature is None else temperature,
    )
