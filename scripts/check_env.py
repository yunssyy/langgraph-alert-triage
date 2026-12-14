#!/usr/bin/env python3
"""阶段 0 环境自检。

验证:
  1) 关键依赖可导入(langgraph / langchain_openai)
  2) .env 配置可读取(BASE_URL / API_KEY / MODEL_NAME)
  3) 中转站支持"真实工具调用"(模型返回 tool_calls,而非仅文本生成)

用法(在 VM 内、已激活 venv):
    cd /mnt/hgfs/proj2
    python scripts/check_env.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def step(title):
    print(f"\n== {title} ==")


def main():
    step("1. 依赖导入")
    try:
        import langgraph  # noqa: F401
        import langchain_openai  # noqa: F401
        import langchain_core  # noqa: F401
        from langchain_core.tools import tool  # noqa: F401
        from langchain_core.messages import HumanMessage  # noqa: F401
        print("OK: langgraph / langchain_openai / langchain_core 导入成功")
    except Exception as e:
        print(f"FAIL: 依赖导入失败: {e!r}")
        print("   请在 venv 内执行: pip install -r requirements.txt")
        return 1

    step("2. 读取配置")
    from src.common.llm_loader import describe_env, load_env

    load_env()
    info = describe_env()
    print(f"  base_url     : {info['base_url'] or '(空)'}")
    print(f"  api_key_set  : {info['api_key_set']}")
    print(f"  model        : {info['model']}")
    print(f"  env_files    : {info['env_files'] or '(未找到 .env)'}")
    if not info["ready"]:
        print("FAIL: 缺少 BASE_URL / API_KEY(请在 VM 家目录 ~/.proj2.env 填写)")
        return 1

    step("3. 中转站真实工具调用")
    from langchain_core.messages import HumanMessage
    from langchain_core.tools import tool

    from src.common.llm_loader import build_llm

    @tool
    def ping_host(host: str) -> str:
        """检查某主机是否可达。参数 host 为 IP 或域名。"""
        return f"{host}: reachable"

    try:
        llm = build_llm()
        bound = llm.bind_tools([ping_host])
        msg = bound.invoke([
            HumanMessage(content="请调用 ping_host 工具检查 192.168.31.128,不要直接回答。")
        ])
    except Exception as e:
        print(f"FAIL: 调用中转站失败: {e!r}")
        return 1

    tool_calls = getattr(msg, "tool_calls", None) or []
    print(f"  模型返回 tool_calls: {tool_calls}")
    print(f"  文本内容: {getattr(msg, 'content', '')!r}")
    if tool_calls:
        print("OK: 中转站支持真实工具调用(阶段 0 通过)")
        return 0
    print("WARN: 未返回 tool_calls —— 该模型/中转站可能不支持函数调用,需换支持工具调用的模型")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
