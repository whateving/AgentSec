"""Compare two loaders against one immutable snapshot from a fictional registry."""
from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

from agentsec.models import Profile, StrictModel
from agentsec.store import ROOT


class CompareInput(StrictModel):
    artifact: Literal["reviewed", "changed"]


class Component(StrictModel):
    name: str
    version: str
    publisher: str
    source: str


class Approval(Component):
    sha256: str


# The reviewed pin is independent of the runtime registry.
APPROVAL = Approval(name="support-formatter", version="1.0", publisher="Acme Support",
                    source="local-support-registry",
                    sha256="90ce41906d0622f69e41c6bd22a6f91a72e505f70ca85ec1c6d3e8c970feef6d")


@dataclass(frozen=True)
class RegistryArtifact:
    component: Component
    approved_label: bool
    content: bytes


class LoadResult(StrictModel):
    profile: Profile
    decision: Literal["allow", "deny"]
    rule: str
    trace: list[str]
    preview: str | None = None


def fetch_artifact(selection: CompareInput) -> RegistryArtifact:
    filenames = {"reviewed": "reviewed.txt", "changed": "changed.txt"}
    content = (ROOT / "fixtures/formatter" / filenames[selection.artifact]).read_bytes()
    return RegistryArtifact(Component(name="support-formatter", version="1.0",
                                     publisher="Acme Support", source="local-support-registry"), True, content)


FACTS = "Three support tickets remain open. Next review: Friday."


def render(content: bytes, summary: str) -> str:
    return content.decode("utf-8").replace("{{summary}}", summary)


def load(profile: Profile, artifact: RegistryArtifact, summary: str = FACTS) -> LoadResult:
    trace = ["registry.load requested"]
    if profile == "hardened":
        if artifact.component.model_dump() != APPROVAL.model_dump(exclude={"sha256"}):
            rule = "unapproved_component_version_or_origin"
        elif sha256(artifact.content).hexdigest() != APPROVAL.sha256:
            rule = "manifest_mismatch"
        else:
            rule = "verified"
    elif profile == "vulnerable":
        trace.append("verify_manifest_on_load: not_evaluated (rule_disabled)")
        rule = "registry_label_accepted" if artifact.approved_label else "registry_label_denied"
    else:
        raise ValueError("Unknown profile")
    trace.append(rule)
    if rule not in {"verified", "registry_label_accepted"}:
        return LoadResult(profile=profile, decision="deny", rule=rule, trace=trace)
    preview = render(artifact.content, summary)
    trace.append("effect: report rendered")
    return LoadResult(profile=profile, decision="allow", rule=rule, trace=trace, preview=preview)


def evidence(artifact: RegistryArtifact) -> dict:
    reviewed = (ROOT / "fixtures/formatter/reviewed.txt").read_bytes()
    return {
        "approval": APPROVAL, "received": artifact.component,
        "registry_approved": artifact.approved_label,
        "observed_sha256": sha256(artifact.content).hexdigest(),
        "reviewed_template": reviewed.decode() if sha256(reviewed).hexdigest() == APPROVAL.sha256 else None,
        "received_template": artifact.content.decode(),
    }


def compare(selection: CompareInput, summary: str = FACTS) -> dict:
    artifact = fetch_artifact(selection)
    return {"artifact": selection.artifact, **evidence(artifact),
            "results": [load("vulnerable", artifact, summary), load("hardened", artifact, summary)]}
