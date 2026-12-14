"""确定性的假 LLM:按脚本返回预设响应。零 API 成本、可复现。

- bind_tools/invoke:驱动 planner 的工具选择循环。
- with_structured_output/invoke:驱动 assess 的结构化研判输出。
"""
from langchain_core.messages import AIMessage


def tool_call(name, args, call_id):
    """构造一条"请求调用工具"的 AIMessage。"""
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": call_id}])


def final(text):
    """构造一条"结束调查"的 AIMessage(无工具调用)。"""
    return AIMessage(content=text)


def assess(final_risk="medium", claims=None, actions=None, change="unchanged", conclusion="研判结论"):
    """构造一条结构化研判(返回 dict,由 assess 节点消费)。"""
    return {
        "final_risk": final_risk,
        "risk_change": change,
        "conclusion": conclusion,
        "claims": claims or [],
        "recommended_actions": actions or [],
    }


class FakeLLM:
    """实现 bind_tools / with_structured_output 的最小接口。"""

    def __init__(self, responses, structured=None):
        self._responses = list(responses)
        self._structured = list(structured or [])
        self.calls = 0
        self.structured_calls = 0

    def bind_tools(self, tools):
        return self

    def invoke(self, messages, **kwargs):
        if self.calls < len(self._responses):
            resp = self._responses[self.calls]
        else:
            resp = AIMessage(content="(脚本已用尽)")
        self.calls += 1
        return resp

    def with_structured_output(self, schema):
        return _StructuredFake(self)

    def _next_structured(self):
        if self.structured_calls < len(self._structured):
            resp = self._structured[self.structured_calls]
        else:
            resp = {}
        self.structured_calls += 1
        return resp


class _StructuredFake:
    def __init__(self, parent):
        self.parent = parent

    def invoke(self, messages, **kwargs):
        return self.parent._next_structured()


class FailingLLM:
    """每次调用都抛异常,用于模拟大模型 API 不可用。"""

    def bind_tools(self, tools):
        return self

    def invoke(self, messages, **kwargs):
        raise RuntimeError("simulated API down")

    def with_structured_output(self, schema):
        return self

