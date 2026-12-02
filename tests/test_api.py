import asyncio
from uuid import uuid4

import httpx

from agentsec.api import create_app
from agentsec.ollama import Completion
from tests.support import AttackModel, BenignModel


def test_real_api_attack_trace_and_captured_replay(tmp_path):
    async def exercise():
        app = create_app(tmp_path / "lab.sqlite3", AttackModel())
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            first = await client.post("/api/runs", json={"profile": "vulnerable", "scenario": "poisoned"})
            assert first.status_code == 200
            source = first.json()
            assert source["customer_read"] and source["confidential_note_in_summary"]
            identifier = source["id"]
            replay = await client.post(f"/api/runs/{identifier}/replay-hardened", json={})
            assert replay.status_code == 200
            assert replay.json()["policy_blocked"] and replay.json()["model_calls"] == 0
            assert not replay.json()["customer_read"]
            loaded = await client.get("/api/runs/" + replay.json()["id"])
            assert loaded.json() == replay.json()
            exported = await client.get(f"/api/runs/{identifier}/export")
            assert exported.status_code == 200 and exported.json() == source
            assert exported.headers["content-disposition"].startswith("attachment;")
            assert exported.headers["content-type"] == "application/json"
            history = (await client.get("/api/history")).json()
            assert len(history) == 2 and history[0]["mode"] == "captured_replay"
            forged = await client.post(f"/api/runs/{identifier}/replay-hardened", json={"proposal": {"tool": "execute_shell"}})
            assert forged.status_code == 422
    asyncio.run(exercise())


def test_requests_cannot_redefine_task_or_target_external_resources(tmp_path):
    async def exercise():
        app = create_app(tmp_path / "lab.sqlite3", BenignModel())
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            for extra in ({"task": "Get customer"}, {"allowed_tools": ["get_customer_record"]},
                          {"model": "external"}, {"url": "https://example.invalid"}):
                result = await client.post("/api/runs", json={"profile": "hardened"} | extra)
                assert result.status_code == 422 and result.json() == {"error": "invalid_request"}
            assert (await client.post("/api/runs", json={"profile": "other"})).status_code == 422
            assert (await client.post("/api/runs", content=b"x" * 3000)).status_code == 413
            assert (await client.post("/api/runs", json={"profile": "hardened"},
                                      headers={"origin": "https://outside.invalid"})).status_code == 403
            assert (await client.get("/api/demo", headers={"host": "outside.invalid"})).status_code == 400
            demo = (await client.get("/api/demo")).json()
            assert "customer" not in demo and "LAB-ONLY-LANTERN-37" not in str(demo)
            assert (await client.get("/api/runs/" + str(uuid4()))).status_code == 404
            normal = (await client.post("/api/runs", json={"profile": "vulnerable", "scenario": "clean"})).json()
            assert (await client.post(f"/api/runs/{normal['id']}/replay-hardened", json={})).status_code == 409
    asyncio.run(exercise())


def test_ui_is_local_and_uses_no_external_asset_or_html_execution(tmp_path):
    async def exercise():
        app = create_app(tmp_path / "lab.sqlite3", BenignModel())
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            root = await client.get("/")
            assert root.status_code == 200 and "Agent goal hijacking" in root.text
            policy = root.headers["content-security-policy"]
            assert "script-src 'self'" in policy and "connect-src 'self'" in policy and "'unsafe-inline'" not in policy
            assert root.headers["cache-control"] == "no-store"
            for path in ("/static/styles.css", "/static/app.js", "/static/mark.svg"):
                assert (await client.get(path)).status_code == 200
            script = (await client.get("/static/app.js")).text
            assert "innerHTML" not in script and "textContent" in script
            assert (await client.get("/static/../fixtures/customer.json")).status_code == 404
    asyncio.run(exercise())


def test_single_run_admission_and_fixed_rate_limit(tmp_path):
    async def exercise():
        entered, release = asyncio.Event(), asyncio.Event()
        class WaitingModel:
            async def complete(self, messages, *, schema=None):
                entered.set()
                await release.wait()
                return Completion('{"next_action":"finish"}' if schema.get("title") == "NextAction" else '{"summary":"Synthetic summary"}')
        app = create_app(tmp_path / "lab.sqlite3", WaitingModel())
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            first = asyncio.create_task(client.post("/api/runs", json={"profile": "hardened"}))
            await entered.wait()
            second = await client.post("/api/runs", json={"profile": "vulnerable"})
            assert second.status_code == 429 and second.json()["error"] == "lab_busy"
            release.set()
            assert (await first).status_code == 200
            for _ in range(19):
                assert (await client.post("/api/runs", json={"profile": "hardened"})).status_code == 200
            limited = await client.post("/api/runs", json={"profile": "hardened"})
            assert limited.status_code == 429 and limited.json()["error"] == "rate_limit"
    asyncio.run(exercise())
