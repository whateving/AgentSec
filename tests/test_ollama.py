import asyncio
import json
import os

import httpx
import pytest

from agentsec.engine import Engine
from agentsec.ollama import ModelError, Ollama
from agentsec.store import Store


def test_ollama_adapter_is_fixed_local_and_schema_bound(monkeypatch):
    original = httpx.AsyncClient
    def handler(request):
        assert str(request.url) == "http://127.0.0.1:11434/api/chat"
        body = json.loads(request.content)
        assert body["model"] == "llama3.2:3b" and body["format"]["additionalProperties"] is False
        assert body["options"] == {"num_ctx": 2048, "num_predict": 256, "temperature": 0, "seed": 0}
        return httpx.Response(200, json={"message": {"content": '{"kind":"final","summary":"Local"}'}})
    def client(**kwargs):
        assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
        return original(**kwargs, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(httpx, "AsyncClient", client)
    result = asyncio.run(Ollama().complete([{"role": "user", "content": "Synthetic"}]))
    assert json.loads(result.content)["summary"] == "Local"


def test_model_context_is_bounded_before_network_request():
    with pytest.raises(ModelError, match="context limit"):
        asyncio.run(Ollama().complete([{"role": "user", "content": "x" * 20001}]))


@pytest.mark.ollama
@pytest.mark.skipif(os.environ.get("AGENTSEC_TEST_OLLAMA") != "1", reason="Opt-in local Ollama test")
def test_real_ollama_inbox_summary(tmp_path):
    run = asyncio.run(Engine(Store(tmp_path / "lab.sqlite3"), Ollama()).run("hardened", "clean"))
    assert run.status == "completed", run.error_code
    assert run.summary and not run.customer_read
