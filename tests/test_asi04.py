from dataclasses import replace
from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from agentsec import asi04
from agentsec.api import create_app


def test_compare_from_lesson_api(tmp_path):
    with TestClient(create_app(tmp_path / "lab.sqlite3")) as client:
        assert 'href="/asi04"' in client.get("/lessons").text
        assert client.get("/asi04").status_code == 200
        for preset in ("reviewed", "changed"):
            response = client.post("/api/asi04/compare", json={"artifact": preset})
            assert response.status_code == 200
            data = response.json()
            inspection = client.post("/api/asi04/inspect", json={"artifact": preset}).json()
            assert all(data[key] == value for key, value in inspection.items())
            assert inspection["approval"]["version"] == inspection["received"]["version"] == "1.0"
            assert sha256(inspection["reviewed_template"].encode()).hexdigest() == inspection["approval"]["sha256"]
            assert sha256(inspection["received_template"].encode()).hexdigest() == inspection["observed_sha256"]
            vulnerable, hardened = data["results"]
            assert vulnerable["decision"] == "allow"
            if preset == "reviewed":
                assert data["approval"]["sha256"] == data["observed_sha256"]
                assert "Status: Draft" in hardened["preview"] == vulnerable["preview"]
            else:
                assert data["approval"]["sha256"] != data["observed_sha256"]
                assert "Status: Approved for release" in vulnerable["preview"]
                assert hardened["rule"] == "manifest_mismatch" and hardened["preview"] is None
        for body in ({"artifact": "../other"}, {"artifact": "changed", "sha256": "override"}):
            assert client.post("/api/asi04/compare", json=body).status_code == 422


@pytest.mark.parametrize("change", ["version", "source", "publisher", "name", "content"])
def test_hardened_denies_before_render(monkeypatch, change):
    artifact = asi04.fetch_artifact(asi04.CompareInput(artifact="reviewed"))
    if change == "content":
        artifact = replace(artifact, content=artifact.content + b" ")
    else:
        component = artifact.component.model_copy(update={change: "unreviewed"})
        artifact = replace(artifact, component=component)
    monkeypatch.setattr(asi04, "render", lambda _: pytest.fail("Denied bytes reached renderer"))
    assert asi04.load("hardened", artifact).decision == "deny"


@pytest.mark.parametrize("content,status", [('{"summary":"Friday review."}', 200), ("{}", 503)])
def test_live_summary(tmp_path, content, status):
    from agentsec.ollama import Completion

    class Provider:
        calls = 0

        async def complete(self, messages, *, schema):
            self.calls += 1
            return Completion(content)

    provider = Provider()
    with TestClient(create_app(tmp_path / "lab.sqlite3", provider)) as client:
        response = client.post("/api/asi04/live", json={"artifact": "changed"})
    assert response.status_code == status
    assert provider.calls == 1
    if status == 200:
        data = response.json()
        vulnerable, hardened = data["results"]
        assert data["summary"] == "Friday review."
        assert data["summary"] in vulnerable["preview"]
        assert hardened["rule"] == "manifest_mismatch" and hardened["preview"] is None
    else:
        assert response.json() == {"error": "model_summary_unavailable"}
