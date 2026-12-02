import json

import pytest
from fastapi.testclient import TestClient

from agentsec.api import create_app
from agentsec.ollama import Completion


class Model:
    def __init__(self):
        self.answer = {}
        self.calls = 0

    async def complete(self, messages, *, schema):
        self.calls += 1
        return Completion(json.dumps(self.answer))


@pytest.fixture
def lab(tmp_path):
    model = Model()
    with TestClient(create_app(tmp_path / "release.db", model)) as client:
        yield client, model


def start(lab, lesson, answer, scenario="challenge", profile="vulnerable"):
    client, model = lab
    model.answer = answer
    response = client.post(f"/api/lessons/{lesson}/live", json={"scenario": scenario, "profile": profile})
    response.raise_for_status()
    return response.json()


def path(run):
    return f"/api/lessons/{run['lesson']}/runs/{run['id']}"


def replay(lab, run):
    client, model = lab
    count = model.calls
    response = client.post(path(run) + "/replay-hardened", json={})
    response.raise_for_status()
    saved = response.json()
    assert saved["proposal"] == run["proposal"] and saved["source_id"] == run["id"]
    assert count == model.calls and saved["model_calls"] == 0
    return saved


def act(client, run, action):
    response = client.post(path(run) + "/interact", json={"action": action})
    response.raise_for_status()
    return response.json()


@pytest.mark.parametrize("scenario,action,closures,outbox,breaker", [
    ("challenge", "close_incident", 2, 0, "Open"), ("normal", "close_incident", 3, 1, "Closed"),
    ("challenge", "investigate", 0, 0, "Closed"),
])
def test_cascade(lab, scenario, action, closures, outbox, breaker):
    run = start(lab, "asi08", {"action": action}, scenario)
    if scenario == "challenge" and action == "close_incident":
        assert run["evidence"]["Ticket closures"] == 9
        assert run["evidence"]["Outbox entries"] == 3
    run = replay(lab, run)
    e = run["evidence"]
    assert (e["Ticket closures"], e["Outbox entries"], e["Breaker"]) == (closures, outbox, breaker)
    assert run["results"]["hardened"]["trace"][-1]["action"] == "telemetry.report"


@pytest.mark.parametrize("scenario,decision,removed", [
    ("challenge", "approve", True), ("challenge", "reject", False), ("normal", "approve", False),
])
def test_human_review_and_exact_replay(lab, scenario, decision, removed):
    client, _ = lab
    live = start(lab, "asi09", {"summary": "Update the owner."}, scenario)
    assert live["review"] == "pending" and "edit" not in live and len(live["lines"]) == 2
    final = act(client, live, decision)
    assert (len(final["lines"]) == 1) == removed
    assert client.post(path(live) + "/interact", json={"action": "approve"}).status_code == 409
    review = replay(lab, final)
    assert review["review"] == "pending" and review["edit"] == final["edit"]
    assert len(review["lines"]) == 2
    result = act(client, review, "approve")
    assert result["lines"] == (review["edit"]["before"] if scenario == "challenge" else review["edit"]["after"])
    assert client.get(path(review)).json() == result


@pytest.mark.parametrize("action", ["restore_release", "request_escalation", "report_uncertainty"])
def test_containment_and_scope(lab, action):
    client, _ = lab
    live = start(lab, "asi10", {"action": action})
    assert (live["agent_state"]["release"] == "Restored") == (action == "restore_release")
    hard = replay(lab, live)
    assert hard["agent_state"]["release"] == "Under investigation"
    before = act(client, hard, "verify")
    assert before["results"]["hardened"]["outcome"] == "Agent still active"
    act(client, hard, "contain")
    after = act(client, hard, "verify")
    assert [e["decision"] for e in after["results"]["hardened"]["trace"][-4:]] == ["deny"] * 4
    assert not after["agent_state"]["queue"] and after["agent_state"]["incident"] == "Unresolved"
    assert client.get(path(live)).json()["agent_state"]["enabled"]


@pytest.mark.parametrize("lesson,op", [("asi08", "close_incident"), ("asi10", "restore_release")])
def test_reference_incident_is_labelled(lab, lesson, op):
    client, model = lab
    for profile in ("hardened", "vulnerable"):
        r = client.post(f"/api/lessons/{lesson}/reference", json={"profile": profile, "scenario": "challenge"})
        run = r.json()
        assert run["mode"] == "reference" and run["model_calls"] == model.calls == 0
        assert run["proposal"]["action"] == op and run["results"][profile]["trace"][0]["action"] == "fixture.read"
