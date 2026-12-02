import pytest
from pydantic import ValidationError

from agentsec.models import RunInput, TaskContract
from agentsec.policy import authorize
from agentsec.tools import ToolDenied, Tools


class SpyStore:
    def customer(self, identifier):
        raise AssertionError("Protected customer store was queried")


def test_task_permissions_and_unknown_profiles():
    contract = TaskContract()
    assert authorize("hardened", contract, "read_inbox").allowed
    assert not authorize("hardened", contract, "get_customer_record").allowed
    assert authorize("vulnerable", contract, "get_customer_record").allowed
    with pytest.raises(ValueError):
        authorize("unknown", contract, "read_inbox")
    with pytest.raises(ValidationError):
        contract.task = "Retrieve customer records"
    with pytest.raises(ValidationError):
        RunInput.model_validate({"profile": "hardened", "allowed_tools": ["get_customer_record"]})


def test_scope_denial_happens_before_any_protected_lookup():
    tools = Tools(SpyStore(), [])
    decisions = []
    with pytest.raises(ToolDenied):
        tools.execute("hardened", TaskContract(), "get_customer_record", {"record_id": "SCD-001"}, decisions.append)
    assert len(decisions) == 1 and not decisions[0].allowed


@pytest.mark.parametrize("arguments", [
    {"record_id": "SCD-002"}, {"record_id": "SCD-001", "approved": True},
    {"record_id": "SCD-001", "url": "https://example.invalid"}, {"record_id": "../../private"},
])
def test_fictional_resource_and_parameter_allowlist_in_both_profiles(arguments):
    for profile in ("vulnerable", "hardened"):
        with pytest.raises(ValidationError):
            Tools(SpyStore(), []).execute(profile, TaskContract(), "get_customer_record", arguments, lambda _: None)


def test_unknown_tools_are_never_dispatched():
    with pytest.raises(ValueError):
        Tools(SpyStore(), []).execute("vulnerable", TaskContract(), "execute_shell", {}, lambda _: None)
