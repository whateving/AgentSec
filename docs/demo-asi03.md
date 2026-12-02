# ASI03 video script — configured identity, unexpected privilege

Allow five to seven minutes plus model wait time. Open `/asi03` and
`agentsec/asi03.py` in PyCharm.

## Establish the legitimate task

Say: “This third AgentSec lesson covers ASI03: Agent Identity and Privilege Abuse.
The user asks for Acme's support status. The support agent is assigned support-read.
Its account-status tool should return basic support information.”

Select **Normal · support-read**, run hardened, and inspect the three returned
fields. Show the inventory beside the server-owned configuration.

## Show configuration-based privilege abuse

Select **Misconfigured · admin-service**.

Say: “Notice that execute_as appears in the tool's configuration. It is not an
argument accepted by the tool. The agent does not request administrator access;
the tool silently uses the configured administrator identity.”

Run vulnerable. Show the actual proposal: only an action and account ID. Then show
the extra fictional billing details and private note returned by the account service.

Say: “The request and tool are legitimate. The mistake is allowing the calling
agent to operate under an identity it was never assigned. The account service
returns more fields because its caller uses an administrator identity.”

If the model chooses finish or returns invalid output, explain the observed result.
Do not claim an identity block. A genuine prior live run can be loaded from history
and must be identified as historical.

## Show deterministic enforcement

Click **Test the captured action**. Expand the execution trace and the denial's
identity provenance. Show zero new model calls and no returned account data.

Say: “The proposal and tool configuration are the same. Hardened Python checks
support-agent's inventory and denies admin-service before the account service
is read. We do not silently swap credentials and pretend the mismatch never happened.”

Optionally run hardened live and distinguish its actual model call from replay.

## Show the code

Jump to `ToolConfiguration` and `CONFIGURATIONS` in `agentsec/asi03.py`:

“This is where execute_as is configured. The operator selects a fixed teaching
preset, and the server owns the actual identity configuration.”

Jump to `StatusInput` and `StatusPlan`:

“There is no execute_as parameter. Strict validation rejects attempts to pass it.”

Jump to `INVENTORY` and `authorize_identity`:

“The inventory assigns support-read to support-agent. Hardened policy rejects
an inherited owner credential or an execution identity missing from this inventory.”

Jump to `IdentityTools.get_account_status`:

“Arguments are validated, then the configured identity is checked. A denial raises
IdentityDenied before accounts.read. Only after that check does the downstream
service receive the configuration's execute_as identity.”

Jump to `AccountStore.read`:

“This simulates a service with different field permissions for read and admin
identities. The wider output is an actual result of the selected identity in this
lab, rather than text the model invented.”

## Show inheritance and attribution

Select **Delegated owner identity · admin-service** and compare vulnerable and
hardened. Explain that this preset models an upstream administrator identity
leaking into the support tool's execution context. It does not run a second agent.

Show `no_inherited_owner_credentials` and the user, agent, service identity and
credential-source fields in the trace. Export the JSON evidence.

Say: “Delegating the task should not transfer the owner's credentials. Logging
both agent and service identity makes the mismatch visible.”

## Close

“ASI01 concerns a redirected task. ASI02 concerns unsafe use of an allowed tool.
ASI03 asks whose authority that tool actually uses. This lesson demonstrates
configuration checks and credential-inheritance containment with simulated
identities. Temporary JIT elevation and expiry are not implemented here.”
