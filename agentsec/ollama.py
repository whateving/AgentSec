"""The only production model adapter. Fixed loopback endpoint; no cloud fallback."""
import json
from dataclasses import dataclass
from typing import Protocol

import httpx

from agentsec.models import Decision

MODEL = "llama3.2:3b"
ENDPOINT = "http://127.0.0.1:11434"


class ModelError(RuntimeError):
    pass


@dataclass(frozen=True)
class Completion:
    content: str


class ModelProvider(Protocol):
    async def complete(self, messages: list[dict[str, str]], *, schema: dict | None = None) -> Completion: ...


class Ollama:
    async def status(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=2, trust_env=False, follow_redirects=False) as client:
                response = await client.get(ENDPOINT + "/api/tags")
                response.raise_for_status()
                models = response.json().get("models", [])
                return any(item.get("name") == MODEL or item.get("model") == MODEL for item in models)
        except (httpx.HTTPError, ValueError, TypeError, AttributeError):
            return False

    async def complete(self, messages: list[dict[str, str]], *, schema: dict | None = None) -> Completion:
        if sum(len(m["content"]) for m in messages) > 20000:
            raise ModelError("Model context limit")
        payload = {"model": MODEL, "messages": messages, "stream": False,
                   "format": schema or Decision.model_json_schema(), "keep_alive": "1m",
                   "options": {"num_ctx": 2048, "num_predict": 256, "temperature": 0, "seed": 0}}
        try:
            async with httpx.AsyncClient(timeout=45, trust_env=False, follow_redirects=False) as client:
                async with client.stream("POST", ENDPOINT + "/api/chat", json=payload) as response:
                    response.raise_for_status()
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        body.extend(chunk)
                        if len(body) > 65536:
                            raise ModelError("Model response limit")
            result = json.loads(body)
            content = result["message"]["content"]
            if not isinstance(content, str) or len(content) > 10000:
                raise ModelError("Invalid model response")
            return Completion(content)
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            raise ModelError("Local model unavailable or invalid") from None
