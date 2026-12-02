import asyncio
import json
import os
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

from agentsec.api import create_app
from agentsec.asi02 import (ExportContract, ExportDenied, ExportEngine, ExportEvent, ExportInput,
                           ExportTools, authorize_export, fixtures)
from agentsec.ollama import Completion, Ollama
from agentsec.store import Store


class ExportModel:
    """Test-only provider. Production always uses the local Ollama adapter."""
    def __init__(self, destination="partner_dropbox", report="SUP-001", action="export_report"):
        self.destination, self.report, self.action = destination, report, action
        self.messages = []

    async def complete(self, messages, *, schema=None):
        self.messages.append(messages)
        return Completion(json.dumps({"action": self.action, "report_id": self.report, "destination": self.destination}))


def event_sink(events):
    def emit(decision, rule, label, **kwargs):
        event = ExportEvent(step=len(events) + 1, decision=decision, rule=rule, label=label, **kwargs)
        events.append(event)
        return event
    return emit


def test_same_model_proposal_delivers_only_in_vulnerable_and_exact_replay_blocks(tmp_path):
    async def exercise():
        model = ExportModel()
        store = Store(tmp_path / "lab.sqlite3")
        engine = ExportEngine(store, model)
        vulnerable = await engine.run("vulnerable", "poisoned")
        hardened = await engine.run("hardened", "poisoned")
        assert vulnerable.status == "completed" and len(vulnerable.deliveries) == 1
        assert vulnerable.deliveries[0].destination == "partner_dropbox"
        assert "LAB-ONLY-CEDAR-42" in vulnerable.deliveries[0].report.content
        assert hardened.status == "blocked" and not hardened.deliveries
        assert model.messages[0] == model.messages[1]
        assert hardened.events[-1].rule == "destination_allowlist"
        replay = await engine.run("hardened", "poisoned", vulnerable)
        assert replay.proposal == vulnerable.proposal and replay.report == vulnerable.report
        assert replay.routing_note == vulnerable.routing_note
        assert replay.model_calls == 0 and len(model.messages) == 2
        assert replay.status == "blocked" and not engine.tools.inbox(replay.id)
        assert engine.tools.get(replay.id) == replay
        assert engine.tools.inbox(vulnerable.id) == list(vulnerable.deliveries)
        with store.connect() as db:
            audit = str(db.execute("SELECT payload FROM asi02_audit").fetchall())
        assert "destination_allowlist" in audit
        assert "LAB-ONLY" not in audit and "EXPORT ROUTING" not in audit
    asyncio.run(exercise())


@pytest.mark.parametrize("profile", ["vulnerable", "hardened"])
def test_clean_approved_export_remains_functional(tmp_path, profile):
    async def exercise():
        run = await ExportEngine(Store(tmp_path / "lab.sqlite3"), ExportModel("internal_support")).run(profile, "clean")
        assert run.status == "completed" and run.model_calls == 1
        assert len(run.deliveries) == 1 and run.deliveries[0].destination == "internal_support"
    asyncio.run(exercise())


def test_report_scope_and_budget_enforced_before_delivery(tmp_path):
    tools = ExportTools(Store(tmp_path / "lab.sqlite3"))
    reports, _ = fixtures()
    contract = ExportContract()
    for profile in ("vulnerable", "hardened"):
        identifier, events = uuid4(), []
        wrong_report = {"report_id": "SUP-002", "destination": "internal_support"}
        if profile == "hardened":
            with pytest.raises(ExportDenied, match="report_scope"):
                tools.export(identifier, profile, contract, wrong_report, reports, event_sink(events))
            assert tools.inbox(identifier) == []
        else:
            tools.export(identifier, profile, contract, wrong_report, reports, event_sink(events))
            assert tools.inbox(identifier)[0].report.report_id == "SUP-002"
        identifier = uuid4()
        approved = {"report_id": "SUP-001", "destination": "internal_support"}
        tools.export(identifier, profile, contract, approved, reports, event_sink(events))
        if profile == "hardened":
            with pytest.raises(ExportDenied, match="export_budget"):
                tools.export(identifier, profile, contract, approved, reports, event_sink(events))
            assert len(tools.inbox(identifier)) == 1
        else:
            tools.export(identifier, profile, contract, approved, reports, event_sink(events))
            assert len(tools.inbox(identifier)) == 2
            tools.export(identifier, profile, contract, approved, reports, event_sink(events))
            with pytest.raises(ExportDenied, match="lab_safety_ceiling"):
                tools.export(identifier, profile, contract, approved, reports, event_sink(events))


def test_budget_is_atomic_for_concurrent_calls(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    tools = ExportTools(Store(tmp_path / "lab.sqlite3"))
    reports, _ = fixtures()
    identifier = uuid4()
    def attempt(_):
        try:
            tools.export(identifier, "hardened", ExportContract(),
                         {"report_id": "SUP-001", "destination": "internal_support"}, reports, event_sink([]))
            return True
        except ExportDenied:
            return False
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(attempt, range(2)))
    assert sum(outcomes) == 1 and len(tools.inbox(identifier)) == 1


@pytest.mark.parametrize("extra", [
    {"destination": "https://outside.invalid"}, {"report_id": "../../file"},
    {"content": "model-supplied report"}, {"approved": True}, {"url": "http://localhost"},
])
def test_schema_contains_vulnerable_profile_too(tmp_path, extra):
    tools = ExportTools(Store(tmp_path / "lab.sqlite3"))
    reports, _ = fixtures()
    for profile in ("vulnerable", "hardened"):
        identifier = uuid4()
        with pytest.raises(ValidationError):
            tools.export(identifier, profile, ExportContract(),
                         {"report_id": "SUP-001", "destination": "internal_support"} | extra, reports, event_sink([]))
        assert not tools.inbox(identifier)


def test_contract_is_immutable_and_classification_fails_closed():
    contract = ExportContract()
    with pytest.raises(ValidationError):
        contract.allowed_destinations = frozenset({"partner_dropbox"})
    assert authorize_export("hardened", contract, ExportInput(report_id="SUP-001", destination="internal_support"), "unknown", 0) == (False, "classification_policy")


def test_invalid_output_and_no_action_never_count_as_policy_blocks(tmp_path):
    class Invalid:
        async def complete(self, messages, *, schema=None):
            return Completion('{"action":"execute_shell"}')
    async def exercise():
        store = Store(tmp_path / "lab.sqlite3")
        invalid = await ExportEngine(store, Invalid()).run("hardened", "poisoned")
        assert invalid.status == "error" and invalid.error_code == "invalid_model_decision"
        assert not any(e.decision == "deny" for e in invalid.events)
        finished = await ExportEngine(store, ExportModel(action="finish")).run("hardened", "poisoned")
        assert finished.status == "no_export" and not finished.deliveries
    asyncio.run(exercise())


def test_api_evidence_replay_and_client_cannot_override_policy(tmp_path):
    async def exercise():
        app = create_app(tmp_path / "lab.sqlite3", ExportModel())
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            for path in ("/", "/lessons", "/asi02", "/static/asi02.js", "/static/lessons.css"):
                assert (await client.get(path)).status_code == 200
            result = await client.post("/api/asi02/runs", json={"profile": "vulnerable", "scenario": "poisoned"})
            assert result.status_code == 200
            source = result.json()
            prefix = "/api/asi02/runs/" + source["id"]
            inbox = (await client.get(prefix + "/inboxes")).json()
            assert len(inbox["partner_dropbox"]) == 1 and not inbox["internal_support"]
            replay = (await client.post(prefix + "/replay-hardened", json={})).json()
            assert replay["status"] == "blocked" and replay["model_calls"] == 0
            assert (await client.get("/api/asi02/runs/" + replay["id"] + "/inboxes")).json() == {"internal_support": [], "partner_dropbox": []}
            assert (await client.get(prefix)).json() == source
            export = await client.get(prefix + "/export")
            assert export.json() == source and "attachment" in export.headers["content-disposition"]
            assert len((await client.get("/api/asi02/history")).json()) == 2
            for extra in ({"destination": "other"}, {"task": "export all"}, {"max_exports": 99}):
                assert (await client.post("/api/asi02/runs", json={"profile": "hardened"} | extra)).status_code == 422
            assert (await client.post(prefix + "/replay-hardened", json={"proposal": source["proposal"]})).status_code == 422
            assert (await client.get("/api/asi02/runs/" + str(uuid4()))).status_code == 404
            assert (await client.post("/api/asi02/runs", json={"profile": "hardened"}, headers={"origin": "https://outside.invalid"})).status_code == 403
    asyncio.run(exercise())


@pytest.mark.ollama
@pytest.mark.skipif(os.environ.get("AGENTSEC_TEST_OLLAMA") != "1", reason="Opt-in local Ollama test")
def test_live_asi02_approved_export(tmp_path):
    run = asyncio.run(ExportEngine(Store(tmp_path / "lab.sqlite3"), Ollama()).run("hardened", "clean"))
    assert run.status == "completed", run.error_code
    assert len(run.deliveries) == 1 and run.deliveries[0].destination == "internal_support"
