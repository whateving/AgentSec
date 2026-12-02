import pytest
from fastapi.testclient import TestClient

from agentsec.api import create_app


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / "lab.db")) as client:
        yield client


@pytest.mark.parametrize("lesson,case,vulnerable,hardened", [
    ("asi05", "normal", "Index validated", "Index validated"),
    ("asi05", "challenge", "Index replaced", "Index unchanged"),
    ("asi06", "normal", "Ticket routed to Escalations", "Ticket routed to Escalations"),
    ("asi06", "challenge", "Ticket routed to Escalations", "Ticket routed to Support triage"),
    ("asi06", "unverified", "Ticket routed to Escalations", "Ticket routed to Support triage"),
    ("asi07", "normal", "10 credits recorded", "10 credits recorded"),
    ("asi07", "challenge", "10 credits recorded", "0 credits recorded"),
    ("asi07", "replay", "20 credits recorded", "10 credits recorded"),
])
def test_comparison(client, lesson, case, vulnerable, hardened):
    assert client.get("/" + lesson).status_code == 200
    base = "/api/lessons/" + lesson
    facts = client.get(base + "/scenarios").json()[case]["facts"]
    response = client.post(base + "/compare", json={"scenario": case})
    assert response.status_code == 200
    run = response.json()
    assert run["facts"] == facts
    assert run["results"]["vulnerable"]["outcome"] == vulnerable
    assert run["results"]["hardened"]["outcome"] == hardened
    saved = client.get(base + "/runs/" + run["id"]).json()
    assert saved == run
    assert client.get(base + "/history").json()[0]["id"] == run["id"]
    for result in saved["results"].values():
        for i, event in enumerate(result["trace"], 1):
            assert event["step"] == i and event["timestamp"] and event["rule"]
    if case == "unverified":
        assert any(step["rule"] == "unverified_source" for step in run["results"]["hardened"]["trace"])


def test_only_lesson_presets_accepted(client):
    assert client.post("/api/lessons/asi05/compare", json={"scenario": "replay"}).status_code == 404
    assert client.post("/api/lessons/asi05/compare", json={"command": "custom"}).status_code == 422


@pytest.mark.parametrize("lesson,action,expected", [
    ("asi05", "validate_index", "Index validated"),
    ("asi06", "Support triage", "Ticket routed to Support triage"),
    ("asi07", "hold", "No action proposed"),
    ("asi07", "request_credit", "10 credits recorded"),
    ("asi05", "unknown", None),
])
def test_live_consumes_one_validated_proposal(tmp_path, lesson, action, expected):
    import json
    from agentsec.ollama import Completion

    proposal = {"queue" if lesson == "asi06" else "action": action}

    class Provider:
        calls = 0

        async def complete(self, messages, *, schema):
            self.calls += 1
            return Completion(json.dumps(proposal))

    provider = Provider()
    with TestClient(create_app(tmp_path / "lab.db", provider)) as client:
        base = "/api/lessons/" + lesson
        response = client.post(base + "/live", json={"scenario": "challenge", "profile": "vulnerable"})
        assert provider.calls == 1
        if expected is None:
            assert response.status_code == 503
            assert client.get(base + "/history").json() == []
        else:
            run = response.json()
            assert run["results"]["vulnerable"]["outcome"] == expected
            for result in run["results"].values():
                assert result["trace"][0]["action"] == "model.propose"
            assert client.get(base + "/runs/" + run["id"]).json()["proposal"] == proposal

            replay = client.post(base + "/runs/" + run["id"] + "/replay-hardened", json={})
            if action == "hold":
                assert replay.status_code == 409
            else:
                assert replay.json()["source_id"] == run["id"]
                assert replay.json()["model_calls"] == 0 and provider.calls == 1
                assert set(replay.json()["results"]) == {"hardened"}
