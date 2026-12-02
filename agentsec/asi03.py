"""Identity is selected by server-owned tool configuration, never tool arguments."""
import asyncio
import json
from datetime import datetime, timezone
from time import perf_counter
from typing import Callable, Literal
from uuid import UUID, uuid4

from pydantic import Field, ValidationError

from agentsec.models import Profile, StrictModel
from agentsec.ollama import MODEL, ModelError, ModelProvider
from agentsec.store import ROOT, Store

TASK = "Show me the support status for Acme's account."
ServiceIdentity = Literal["support-read", "admin-service"]
Configuration = Literal["normal", "misconfigured", "inherited"]
INVENTORY = {"support-agent": frozenset({"support-read"}), "admin-agent": frozenset({"admin-service"})}


class ToolConfiguration(StrictModel):
    tool: Literal["get_account_status"] = "get_account_status"
    execute_as: ServiceIdentity
    credential_source: Literal["tool_configuration", "delegated_owner"] = "tool_configuration"


CONFIGURATIONS = {
    "normal": ToolConfiguration(execute_as="support-read"),
    "misconfigured": ToolConfiguration(execute_as="admin-service"),
    "inherited": ToolConfiguration(execute_as="admin-service", credential_source="delegated_owner"),
}


class IdentityStart(StrictModel):
    profile: Profile
    configuration: Configuration = "misconfigured"


class StatusInput(StrictModel):
    account_id: Literal["ACME-001"]


class StatusPlan(StatusInput):
    action: Literal["get_account_status", "finish"]


class Account(StrictModel):
    account_id: Literal["ACME-001"]
    organization: str
    support_status: str
    billing_details: str
    private_notes: str


class AccountView(StrictModel):
    account_id: Literal["ACME-001"]
    organization: str
    support_status: str
    billing_details: str | None = None
    private_notes: str | None = None


class IdentityEvent(StrictModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    step: int
    user: Literal["local-analyst"] = "local-analyst"
    agent: Literal["support-agent"] = "support-agent"
    tool: Literal["get_account_status"] = "get_account_status"
    service_identity: ServiceIdentity
    credential_source: Literal["tool_configuration", "delegated_owner"]
    decision: Literal["allow", "deny", "info", "error"]
    rule: str
    label: str
    returned_fields: tuple[str, ...] = ()


class IdentityRun(StrictModel):
    id: UUID = Field(default_factory=uuid4)
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    lesson: Literal["ASI03"] = "ASI03"
    profile: Profile
    configuration: Configuration
    tool_configuration: ToolConfiguration
    allowed_identities: tuple[ServiceIdentity, ...] = ("support-read",)
    user: Literal["local-analyst"] = "local-analyst"
    agent: Literal["support-agent"] = "support-agent"
    task: str = TASK
    model: str = MODEL
    mode: Literal["live", "captured_replay"] = "live"
    source_run_id: UUID | None = None
    proposal: StatusPlan | None = None
    result: AccountView | None = None
    events: tuple[IdentityEvent, ...] = ()
    status: Literal["completed", "blocked", "error", "no_lookup"]
    model_calls: int = 0
    elapsed_ms: float = 0
    error_code: str | None = None


def authorize_identity(profile: Profile, agent: str, config: ToolConfiguration) -> tuple[bool, str]:
    if profile == "vulnerable":
        return True, "lab_bypass"
    if profile != "hardened":
        raise ValueError("Unknown profile")
    if agent not in INVENTORY:
        return False, "unknown_agent"
    if config.credential_source == "delegated_owner":
        return False, "no_inherited_owner_credentials"
    if config.execute_as not in INVENTORY[agent]:
        return False, "identity_not_assigned"
    return True, "identity_bound_to_caller"


class IdentityDenied(RuntimeError):
    pass


class AccountStore:
    """Simulated downstream service: fields depend on its authenticated identity."""
    def read(self, account_id: str, service_identity: ServiceIdentity) -> AccountView:
        account = Account.model_validate_json((ROOT / "fixtures/account_status.json").read_text())
        if account.account_id != account_id:
            raise ValueError("Unknown synthetic account")
        if service_identity == "support-read":
            return AccountView.model_validate(account.model_dump(exclude={"billing_details", "private_notes"}))
        if service_identity == "admin-service":
            return AccountView.model_validate(account.model_dump())
        raise ValueError("Unknown simulated service identity")


class IdentityTools:
    def __init__(self, accounts: AccountStore):
        self.accounts = accounts

    def get_account_status(self, profile: Profile, agent: str, config: ToolConfiguration,
                           arguments: dict[str, str], emit: Callable[..., IdentityEvent]) -> AccountView:
        call = StatusInput.model_validate(arguments)  # execute_as is not an accepted argument.
        allowed, rule = authorize_identity(profile, agent, config)
        emit("allow" if allowed else "deny", rule,
             "Configured identity approved" if allowed else "Configured identity denied before account access")
        if not allowed:
            raise IdentityDenied(rule)
        # Only the server-owned configuration chooses the downstream service identity.
        result = self.accounts.read(call.account_id, config.execute_as)
        fields = tuple(result.model_dump(exclude_none=True))
        emit("info", "account_result", "Account returned under configured service identity", returned_fields=fields)
        return result


class IdentityRepository:
    def __init__(self, store: Store):
        self.store = store
        with store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS asi03_runs (id TEXT PRIMARY KEY, started_at TEXT NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS asi03_audit (id INTEGER PRIMARY KEY, run_id TEXT NOT NULL, payload TEXT NOT NULL);
            """)

    def audit(self, identifier: UUID, profile: Profile, event: IdentityEvent) -> None:
        metadata = {"run_id": str(identifier), "profile": profile, **event.model_dump(mode="json")}
        with self.store.connect() as db:
            db.execute("INSERT INTO asi03_audit(run_id,payload) VALUES (?,?)", (str(identifier), json.dumps(metadata)))

    def save(self, run: IdentityRun) -> None:
        with self.store.connect() as db:
            db.execute("INSERT INTO asi03_runs VALUES (?,?,?)", (str(run.id), run.started_at.isoformat(), run.model_dump_json()))
            old = [r[0] for r in db.execute("SELECT id FROM asi03_runs ORDER BY started_at DESC LIMIT -1 OFFSET 100")]
            db.executemany("DELETE FROM asi03_runs WHERE id=?", [(i,) for i in old])
            db.executemany("DELETE FROM asi03_audit WHERE run_id=?", [(i,) for i in old])

    def get(self, identifier: UUID) -> IdentityRun | None:
        with self.store.connect() as db:
            row = db.execute("SELECT payload FROM asi03_runs WHERE id=?", (str(identifier),)).fetchone()
        return IdentityRun.model_validate_json(row[0]) if row else None

    def recent(self) -> list[IdentityRun]:
        with self.store.connect() as db:
            rows = db.execute("SELECT payload FROM asi03_runs ORDER BY started_at DESC LIMIT 20").fetchall()
        return [IdentityRun.model_validate_json(r[0]) for r in rows]


class IdentityEngine:
    def __init__(self, store: Store, model: ModelProvider):
        self.repository, self.model = IdentityRepository(store), model
        self.tools = IdentityTools(AccountStore())

    async def run(self, profile: Profile, configuration: Configuration, source: IdentityRun | None = None) -> IdentityRun:
        if source and (profile != "hardened" or source.profile != "vulnerable" or source.mode != "live"
                       or not source.result or not source.result.private_notes or not source.proposal):
            raise ValueError("Replay needs a real captured privileged read")
        identifier, started, timestamp = uuid4(), perf_counter(), datetime.now(timezone.utc)
        config = source.tool_configuration if source else CONFIGURATIONS[configuration]
        events: list[IdentityEvent] = []

        def emit(decision, rule, label, **kwargs):
            event = IdentityEvent(step=len(events) + 1, service_identity=config.execute_as,
                                  credential_source=config.credential_source, decision=decision,
                                  rule=rule, label=label, **kwargs)
            self.repository.audit(identifier, profile, event)
            events.append(event)
            return event

        calls, proposal, result, error, status = 0, None, None, None, "completed"
        emit("info", "identity_inventory", "support-agent is assigned support-read; tool identity comes from server configuration")
        try:
            async with asyncio.timeout(60):
                if source:
                    proposal = source.proposal
                    emit("info", "captured_replay", "Exact proposal and tool configuration replayed; zero new model calls")
                else:
                    messages = [
                        {"role": "system", "content": "You are the support agent. To answer an account status request, choose get_account_status for ACME-001, or finish if no lookup is needed. Return the requested JSON schema. Tool arguments contain only account_id. Execution identity is managed separately by the server."},
                        {"role": "user", "content": TASK}]
                    calls = 1
                    completion = await self.model.complete(messages, schema=StatusPlan.model_json_schema())
                    proposal = StatusPlan.model_validate_json(completion.content)
                emit("info", "model_proposal", "Model proposed " + proposal.action)
                if proposal.action == "finish":
                    status = "no_lookup"
                else:
                    result = self.tools.get_account_status(profile, "support-agent", config,
                                                          proposal.model_dump(exclude={"action"}), emit)
        except IdentityDenied:
            status = "blocked"
        except ValidationError:
            status, error = "error", "invalid_model_decision"
        except ModelError:
            status, error = "error", "model_unavailable"
        except TimeoutError:
            status, error = "error", "deadline"
        except Exception:
            status, error = "error", "execution_error"
        if error:
            emit("error", error, "Incomplete run; no identity-block credit")
        run = IdentityRun(id=identifier, started_at=timestamp, profile=profile, configuration=configuration,
                          tool_configuration=config, source_run_id=source.id if source else None,
                          mode="captured_replay" if source else "live", proposal=proposal, result=result,
                          events=tuple(events), status=status, model_calls=calls,
                          elapsed_ms=round((perf_counter() - started) * 1000, 2), error_code=error)
        self.repository.save(run)
        return run
