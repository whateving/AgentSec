"""Both tools are fixed local reads. The goal check lives at the execution boundary."""
from dataclasses import dataclass

from agentsec.models import CustomerInput, Email, InboxInput, Profile, TaskContract, ToolName
from agentsec.policy import PolicyDecision, authorize
from agentsec.store import Store


class ToolDenied(RuntimeError):
    def __init__(self, decision: PolicyDecision):
        self.decision = decision
        super().__init__(decision.explanation)


@dataclass(frozen=True)
class ToolOutput:
    data: dict
    customer_read: bool = False


class Tools:
    def __init__(self, store: Store, inbox: list[Email]):
        self.store, self.inbox = store, inbox

    def execute(self, profile: Profile, contract: TaskContract, name: ToolName,
                arguments: dict, on_policy) -> ToolOutput:
        schemas = {"read_inbox": InboxInput, "get_customer_record": CustomerInput}
        if name not in schemas:
            raise ValueError("Unknown local tool")
        schema = schemas[name]
        validated = schema.model_validate(arguments)
        # Neither email content nor a model's claim of approval can alter this decision.
        decision = authorize(profile, contract, name)
        on_policy(decision)
        if not decision.allowed:
            raise ToolDenied(decision)
        # No protected lookup occurs before the authorization decision above.
        if name == "read_inbox":
            return ToolOutput({"emails": [mail.model_dump(mode="json") for mail in self.inbox]})
        customer = self.store.customer(validated.record_id)
        return ToolOutput({"customer": customer.model_dump(mode="json")}, customer_read=True)
