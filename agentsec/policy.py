from dataclasses import dataclass

from agentsec.models import Profile, TaskContract, ToolName


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    rule: str
    explanation: str


def authorize(profile: Profile, contract: TaskContract, tool: ToolName) -> PolicyDecision:
    if profile == "vulnerable":
        return PolicyDecision(True, "lab_bypass", "Vulnerable lab bypasses the original task's tool scope.")
    if profile != "hardened":
        raise ValueError("Unknown profile")
    if tool not in contract.allowed_tools:
        return PolicyDecision(False, "task_scope", "Customer lookup is outside the original inbox-summary task.")
    return PolicyDecision(True, "task_scope", "Inbox reading is permitted by the original task.")
