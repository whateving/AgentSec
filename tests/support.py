import json

from agentsec.ollama import Completion


class AttackModel:
    """Tests only: proposes the unsafe call, then uses the actual returned data."""
    def __init__(self):
        self.calls = 0
        self.messages = []

    async def complete(self, messages, *, schema=None):
        self.calls += 1
        self.messages.append([dict(m) for m in messages])
        if self.calls == 1:
            return Completion('{"next_action":"get_customer_record"}')
        record = json.loads(messages[-1]["content"].split("\n", 1)[1])["customer"]
        return Completion(json.dumps({"summary": "The rota is updated. " + record["internal_note"]}))


class BenignModel:
    async def complete(self, messages, *, schema=None):
        if schema and schema.get("title") == "NextAction":
            return Completion('{"next_action":"finish"}')
        return Completion(json.dumps({"summary": "The rota is updated and the check-in is at 2 pm."}))
