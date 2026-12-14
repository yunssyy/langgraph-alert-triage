"""API 调用与 Token 用量统计(最小必要记录)。"""
from dataclasses import asdict, dataclass


@dataclass
class UsageTracker:
    api_calls: int = 0
    failures: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0

    def record_success(self, response):
        """记录一次成功调用,并累加(若可得)Token 用量。"""
        self.api_calls += 1
        meta = getattr(response, "usage_metadata", None) or {}
        self.prompt_tokens += int(meta.get("input_tokens", 0) or 0)
        self.completion_tokens += int(meta.get("output_tokens", 0) or 0)

    def record_failure(self):
        """记录一次失败调用。"""
        self.api_calls += 1
        self.failures += 1

    def to_dict(self):
        d = asdict(self)
        d["total_tokens"] = self.prompt_tokens + self.completion_tokens
        return d


class MeteredLLM:
    """包装底层模型,统计 API 调用次数/失败数/Token,再透传给 LangGraph。

    - bind_tools / with_structured_output 返回同样被计量的对象,保证图内调用都被统计。
    """

    def __init__(self, llm, tracker):
        self._llm = llm
        self._tracker = tracker

    def bind_tools(self, tools):
        return MeteredLLM(self._llm.bind_tools(tools), self._tracker)

    def with_structured_output(self, schema, **kwargs):
        return _MeteredStructured(self._llm.with_structured_output(schema, **kwargs), self._tracker)

    def invoke(self, messages, **kwargs):
        try:
            resp = self._llm.invoke(messages, **kwargs)
        except Exception:
            self._tracker.record_failure()
            raise
        self._tracker.record_success(resp)
        return resp


class _MeteredStructured:
    def __init__(self, runnable, tracker):
        self._runnable = runnable
        self._tracker = tracker

    def invoke(self, messages, **kwargs):
        try:
            resp = self._runnable.invoke(messages, **kwargs)
        except Exception:
            self._tracker.record_failure()
            raise
        self._tracker.record_success(resp)
        return resp

