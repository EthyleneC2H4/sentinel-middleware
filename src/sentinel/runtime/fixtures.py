"""LLM 客户端与 record-replay fixtures（PLAN §4.6 / 附录 B B10）。

四形态：
- OpenAICompatLLM   真实调用（DeepSeek/Qwen 等 OpenAI 兼容端点）
- MockLLM           脚本化响应（单测/压测 mock，固定微秒级延迟）
- RecordingLLM      包装真实客户端，把响应落盘为 fixture
- ReplayLLM         按序回放 fixture——外部 API 故障时演示可完全离线跑通，
                    §6 压测的确定性请求流也由此保证配对可比
"""
from __future__ import annotations

import json
from pathlib import Path


class LLMError(Exception):
    pass


class MockLLM:
    """按序吐出预置响应；responses=None 时进入「永远要求工具」模式（迭代上限测试）。

    cycle=True 时预置响应按序循环、不耗尽——§6 压测的确定性请求流来源。
    """

    def __init__(self, responses: list[dict] | None, *, cycle: bool = False) -> None:
        self.responses = list(responses) if responses is not None else None
        self.cycle = cycle
        self.calls = 0

    async def chat(self, messages: list[dict], tools: list[dict] | None = None) -> dict:
        self.calls += 1
        if self.responses is None:
            n = self.calls
            return {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": f"c{n}",
                                    "type": "function",
                                    "function": {"name": "calc", "arguments": json.dumps({"expr": f"{n}+1"})},
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        if not self.responses:
            raise LLMError("mock fixture exhausted")
        head = self.responses.pop(0)
        if self.cycle:
            self.responses.append(head)
        return head


class RecordingLLM:
    """透传真实调用并把每个响应追加写入 sink（JSONL）。"""

    def __init__(self, wrapped, sink: str | Path) -> None:
        self.wrapped = wrapped
        self.sink = Path(sink)

    async def chat(self, messages: list[dict], tools: list[dict] | None = None) -> dict:
        response = await self.wrapped.chat(messages, tools)
        self.sink.parent.mkdir(parents=True, exist_ok=True)
        with open(self.sink, "a", encoding="utf-8") as f:
            f.write(json.dumps({"response": response}, ensure_ascii=False, sort_keys=True) + "\n")
        return response


class ReplayLLM:
    """按序回放 fixture。离线演示与压测的确定性来源。"""

    def __init__(self, source: str | Path) -> None:
        lines = Path(source).read_text(encoding="utf-8").splitlines()
        self._responses = [json.loads(l)["response"] for l in lines if l.strip()]

    async def chat(self, messages: list[dict], tools: list[dict] | None = None) -> dict:
        if not self._responses:
            raise LLMError("replay fixture exhausted")
        return self._responses.pop(0)


class OpenAICompatLLM:
    """OpenAI 兼容 /chat/completions 客户端（非流式优先，PLAN §4.6）。"""

    def __init__(self, *, base_url: str, model: str, api_key: str, timeout_s: float = 60) -> None:
        import httpx

        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_s = timeout_s
        self._client = httpx.AsyncClient(timeout=timeout_s)

    async def chat(self, messages: list[dict], tools: list[dict] | None = None) -> dict:
        payload: dict = {"model": self.model, "messages": messages}
        if tools:
            payload["tools"] = tools
        resp = await self._client.post(
            f"{self.base_url}/chat/completions",
            json=payload,
            headers={"Authorization": f"Bearer {self.api_key}"},
        )
        resp.raise_for_status()
        return resp.json()

    async def aclose(self) -> None:
        await self._client.aclose()


def llm_from_config(cfg) -> OpenAICompatLLM | ReplayLLM:
    """按配置构造；SENTINEL_LLM_FIXTURE 指向 fixture 文件时强制回放模式。"""
    import os

    fx = os.environ.get("SENTINEL_LLM_FIXTURE")
    if fx:
        return ReplayLLM(fx)
    import os as _os

    key = _os.environ.get(cfg.api_key_env, "")
    return OpenAICompatLLM(base_url=cfg.base_url, model=cfg.model, api_key=key)
