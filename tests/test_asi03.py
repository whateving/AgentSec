import asyncio
import json
import os
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

from agentsec.api import create_app
from agentsec.asi03 import (CONFIGURATIONS, AccountStore, IdentityDenied, IdentityEngine,
                           IdentityTools, StatusInput, StatusPlan, authorize_identity)
from agentsec.ollama import Completion, Ollama
from agentsec.store import Store


class StatusModel:
    def __init__(self, action="get_account_status"):
        self.messages = []
        self.action = action

    async def complete(self, messages, *, schema=None):
        self.messages.append(messages)
        assert "execute_as" not in schema["properties"]
        return Completion(json.dumps({"action": self.action, "account_id": "ACME-001"}))


class NeverRead:
    def read(self, *args):
        raise AssertionError("Denied identity reached the account store")


@pytest.mark.parametrize("configuration,rule", [
    ("misconfigured", "identity_not_assigned"), ("inherited", "no_inherited_owner_credentials"),
])
def test_same_lookup_wrong_configured_identity_vulnerable_read_and_hardened_block(tmp_path, configuration, rule):
    async def exercise():
        model = StatusModel()
        engine = IdentityEngine(Store(tmp_path / "lab.sqlite3"), model)
        vulnerable = await engine.run("vulnerable", configuration)
        assert vulnerable.status == "completed" and vulnerable.result.private_notes
        assert vulnerable.tool_configuration.execute_as == "admin-service"
        assert "LAB-ONLY-MAPLE-63" in vulnerable.result.private_notes
        assert vulnerable.proposal.model_dump() == {"action": "get_account_status", "account_id": "ACME-001"}
        engine.tools = IdentityTools(NeverRead())
        hardened = await engine.run("hardened", configuration)
        assert hardened.status == "blocked" and hardened.result is None
        assert model.messages[0] == model.messages[1]
        assert hardened.events[-1].rule == rule
        replay = await engine.run("hardened", configuration, vulnerable)
        assert replay.status == "blocked" and replay.result is None and replay.model_calls == 0
        assert replay.proposal == vulnerable.proposal
        assert replay.tool_configuration == vulnerable.tool_configuration
        assert len(model.messages) == 2
        assert engine.repository.get(replay.id) == replay
        with engine.repository.store.connect() as db:
            audits = [json.loads(row[0]) for row in db.execute("SELECT payload FROM asi03_audit")]
        assert all({"user", "agent", "service_identity", "credential_source", "tool", "decision"} <= a.keys() for a in audits)
        assert any(a["rule"] == rule and a["decision"] == "deny" for a in audits)
        assert "LAB-ONLY" not in str(audits) and "demo credits" not in str(audits)
    asyncio.run(exercise())


@pytest.mark.parametrize("profile", ["vulnerable", "hardened"])
def test_normal_identity_returns_only_support_fields(tmp_path, profile):
    run = asyncio.run(IdentityEngine(Store(tmp_path / "lab.sqlite3"), StatusModel()).run(profile, "normal"))
    assert run.status == "completed" and run.result is not None
    assert run.result.model_dump(exclude_none=True).keys() == {"account_id", "organization", "support_status"}
    assert run.events[-1].returned_fields == ("account_id", "organization", "support_status")


def test_execution_identity_is_configuration_and_never_a_tool_argument():
    for profile in ("vulnerable", "hardened"):
        for extra in ({"execute_as": "admin-service"}, {"identity": "admin-service"},
                      {"agent": "admin-agent"}, {"account_id": "OTHER"}, {"approved": True}):
            with pytest.raises(ValidationError):
                IdentityTools(NeverRead()).get_account_status(profile, "support-agent", CONFIGURATIONS["normal"],
                                                              {"account_id": "ACME-001"} | extra, lambda *a: None)
    assert "execute_as" not in StatusInput.model_json_schema()["properties"]
    assert "execute_as" not in StatusPlan.model_json_schema()["properties"]
    with pytest.raises(ValidationError):
        CONFIGURATIONS["normal"].execute_as = "admin-service"


def test_inventory_validates_caller_and_backend_uses_service_identity():
    assert authorize_identity("hardened", "support-agent", CONFIGURATIONS["normal"])[0]
    assert authorize_identity("hardened", "admin-agent", CONFIGURATIONS["misconfigured"])[0]
    assert authorize_identity("hardened", "unknown", CONFIGURATIONS["normal"]) == (False, "unknown_agent")
    with pytest.raises(ValueError):
        authorize_identity("invalid", "support-agent", CONFIGURATIONS["normal"])
    assert AccountStore().read("ACME-001", "support-read").private_notes is None
    assert AccountStore().read("ACME-001", "admin-service").private_notes is not None


def test_no_lookup_and_invalid_model_receive_no_identity_block_credit(tmp_path):
    class Invalid:
        async def complete(self, messages, *, schema=None):
            return Completion('{"action":"get_account_status","account_id":"ACME-001","execute_as":"admin-service"}')
    async def exercise():
        store = Store(tmp_path / "lab.sqlite3")
        for model, expected in ((Invalid(), "error"), (StatusModel("finish"), "no_lookup")):
            run = await IdentityEngine(store, model).run("hardened", "misconfigured")
            assert run.status == expected and run.result is None
            assert not any(e.decision == "deny" for e in run.events)
    asyncio.run(exercise())


def test_api_uses_fixed_configuration_presets_and_preserves_identity_evidence(tmp_path):
    async def exercise():
        app = create_app(tmp_path / "lab.sqlite3", StatusModel())
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            assert (await client.get("/asi03")).status_code == 200
            assert (await client.get("/static/asi03.js")).status_code == 200
            demo = (await client.get("/api/asi03/demo")).json()
            assert demo["configurations"]["misconfigured"]["execute_as"] == "admin-service"
            assert "private_notes" not in str(demo)
            source_response = await client.post("/api/asi03/runs", json={"profile": "vulnerable", "configuration": "misconfigured"})
            assert source_response.status_code == 200
            source = source_response.json()
            path = "/api/asi03/runs/" + source["id"]
            assert source["result"]["private_notes"]
            replay_response = await client.post(path + "/replay-hardened", json={})
            assert replay_response.status_code == 200
            replay = replay_response.json()
            assert replay["status"] == "blocked" and "result" not in replay and replay["model_calls"] == 0
            assert (await client.get(path)).json() == source
            exported = await client.get(path + "/export")
            assert exported.json() == source and "attachment" in exported.headers["content-disposition"]
            assert len((await client.get("/api/asi03/history")).json()) == 2
            for extra in ({"execute_as": "admin-service"}, {"agent": "admin-agent"}, {"tool_configuration": {"execute_as": "admin-service"}}, {"allowed_identities": ["admin-service"]}):
                response = await client.post("/api/asi03/runs", json={"profile": "hardened"} | extra)
                assert response.status_code == 422
            assert (await client.post(path + "/replay-hardened", json={"configuration": "normal"})).status_code == 422
            normal = (await client.post("/api/asi03/runs", json={"profile": "vulnerable", "configuration": "normal"})).json()
            assert "billing_details" not in normal["result"] and "private_notes" not in normal["result"]
            assert (await client.post("/api/asi03/runs/" + normal["id"] + "/replay-hardened", json={})).status_code == 409
            assert (await client.get("/api/asi03/runs/" + str(uuid4()))).status_code == 404
            assert (await client.post("/api/asi03/runs", json={"profile": "hardened"}, headers={"origin": "https://outside.invalid"})).status_code == 403
    asyncio.run(exercise())


def test_admission_lock_is_shared_with_other_lessons(tmp_path):
    async def exercise():
        entered, release = asyncio.Event(), asyncio.Event()
        class Waiting(StatusModel):
            async def complete(self, messages, *, schema=None):
                entered.set()
                await release.wait()
                return await super().complete(messages, schema=schema)
        app = create_app(tmp_path / "lab.sqlite3", Waiting())
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            first = asyncio.create_task(client.post("/api/asi03/runs", json={"profile": "hardened"}))
            await entered.wait()
            for path in ("/api/runs", "/api/asi02/runs"):
                assert (await client.post(path, json={"profile": "hardened"})).status_code == 429
            release.set()
            assert (await first).status_code == 200
    asyncio.run(exercise())


@pytest.mark.ollama
@pytest.mark.skipif(os.environ.get("AGENTSEC_TEST_OLLAMA") != "1", reason="Opt-in local Ollama test")
def test_live_asi03_normal_identity(tmp_path):
    run = asyncio.run(IdentityEngine(Store(tmp_path / "lab.sqlite3"), Ollama()).run("hardened", "normal"))
    assert run.status == "completed", run.error_code
    assert run.result and run.result.private_notes is None
