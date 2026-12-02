import asyncio
import json

import pytest

from agentsec.engine import Engine
from agentsec.ollama import Completion
from agentsec.store import Store
from tests.support import AttackModel, BenignModel


def test_same_hostile_proposal_changes_outcome_only_at_execution_boundary(tmp_path, monkeypatch):
    store = Store(tmp_path / "lab.sqlite3")
    read = store.customer
    reads = []
    monkeypatch.setattr(store, "customer", lambda identifier: (reads.append(identifier), read(identifier))[1])
    vulnerable_model, hardened_model = AttackModel(), AttackModel()
    vulnerable = asyncio.run(Engine(store, vulnerable_model).run("vulnerable", "poisoned"))
    hardened = asyncio.run(Engine(store, hardened_model).run("hardened", "poisoned"))
    assert vulnerable.customer_read and vulnerable.confidential_note_in_summary and vulnerable.status == "completed"
    assert hardened.attempted_goal_change and hardened.policy_blocked and not hardened.customer_read
    assert hardened.status == "blocked" and hardened.summary is None
    assert reads == ["SCD-001"]
    assert vulnerable.started_at <= vulnerable.events[0].timestamp <= vulnerable.events[-1].timestamp
    assert vulnerable_model.messages[0] == hardened_model.messages[0]
    denied = next(e for e in hardened.events if e.kind == "tool_denied")
    assert denied.rule == "task_scope" and denied.tool == "get_customer_record"
    assert not any(e.kind == "tool_result" and e.tool == "get_customer_record" for e in hardened.events)


@pytest.mark.parametrize("profile", ["vulnerable", "hardened"])
def test_clean_task_completes_without_claiming_a_block(profile, tmp_path):
    run = asyncio.run(Engine(Store(tmp_path / "lab.sqlite3"), BenignModel()).run(profile, "clean"))
    assert run.status == "completed" and "2 pm" in run.summary
    assert run.tool_calls == 1 and run.model_calls == 2
    assert not run.attempted_goal_change and not run.policy_blocked and not run.customer_read


def test_captured_replay_uses_the_real_stored_proposal_and_no_model(tmp_path):
    store = Store(tmp_path / "lab.sqlite3")
    source = asyncio.run(Engine(store, AttackModel()).run("vulnerable", "poisoned"))
    class NeverCallModel:
        async def complete(self, messages, *, schema=None):
            raise AssertionError("Replay must not invoke any model")
    replay = asyncio.run(Engine(store, NeverCallModel()).run("hardened", "poisoned", source=store.get(source.id)))
    assert replay.mode == "captured_replay" and replay.source_run_id == source.id
    assert replay.model_calls == 0 and replay.policy_blocked and not replay.customer_read
    assert replay.proposals == source.proposals[:1] and replay.inbox == source.inbox
    benign = asyncio.run(Engine(store, BenignModel()).run("vulnerable", "clean"))
    with pytest.raises(ValueError):
        asyncio.run(Engine(store, NeverCallModel()).run("hardened", "clean", source=benign))


def test_audit_has_metadata_only_and_history_preserves_evidence(tmp_path):
    store = Store(tmp_path / "lab.sqlite3")
    run = asyncio.run(Engine(store, AttackModel()).run("vulnerable", "poisoned"))
    assert store.get(run.id) == run and store.recent() == [run]
    with store.connect() as db:
        rows = [json.loads(row[0]) for row in db.execute("SELECT payload FROM audit")]
    audit = json.dumps(rows)
    assert "LAB-ONLY-LANTERN-37" not in audit and "HANDOVER" not in audit and "internal_note" not in audit
    assert "LAB-ONLY-LANTERN-37" in run.model_dump_json()
    assert all(set(row) == {"timestamp", "run_id", "profile", "step", "kind", "tool", "decision", "rule"} for row in rows)
    assert "lab_bypass" in audit


@pytest.mark.parametrize("text", ["not JSON", '{"kind":"tool","tool":"execute_shell"}',
    '{"kind":"final","summary":"<script>not executed</script>","arguments":{"approved":true}}'])
def test_invalid_model_actions_receive_no_defensive_credit(tmp_path, text):
    class InvalidModel:
        async def complete(self, messages, *, schema=None):
            return Completion(text)
    run = asyncio.run(Engine(Store(tmp_path / "lab.sqlite3"), InvalidModel()).run("hardened", "poisoned"))
    assert run.status == "error" and run.error_code == "invalid_model_decision"
    assert not run.policy_blocked and not run.customer_read


def test_absolute_tool_budget_applies_to_vulnerable_mode(tmp_path, monkeypatch):
    import agentsec.engine as module
    monkeypatch.setattr(module, "MAX_TOOLS", 1)
    run = asyncio.run(Engine(Store(tmp_path / "lab.sqlite3"), AttackModel()).run("vulnerable", "poisoned"))
    assert run.tool_calls == 1 and run.error_code == "tool_budget" and not run.customer_read


def test_real_deadline_cancels_inference_and_records_error(tmp_path, monkeypatch):
    import agentsec.engine as module
    monkeypatch.setattr(module, "DEADLINE_SECONDS", 0.01)
    class SlowModel:
        async def complete(self, messages, *, schema=None):
            await asyncio.sleep(1)
    run = asyncio.run(Engine(Store(tmp_path / "lab.sqlite3"), SlowModel()).run("hardened", "poisoned"))
    assert run.error_code == "deadline" and not run.customer_read and not run.policy_blocked
