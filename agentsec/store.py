"""Local synthetic state and metadata-only audit records; no external data source."""
import json
import logging
import sqlite3
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from uuid import UUID

from agentsec.models import Customer, Event, Run

ROOT = Path(__file__).resolve().parents[1]
LOGGER = logging.getLogger("agentsec.audit")


class Store:
    def __init__(self, path: Path):
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        customer = Customer.model_validate_json((ROOT / "fixtures/customer.json").read_text())
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS lesson_traces (id TEXT PRIMARY KEY, lesson TEXT, started_at TEXT, scenario TEXT, payload TEXT);
                CREATE TABLE IF NOT EXISTS customers (id TEXT PRIMARY KEY, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, started_at TEXT NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS audit (sequence INTEGER PRIMARY KEY, run_id TEXT NOT NULL, payload TEXT NOT NULL);
            """)
            db.execute("INSERT OR IGNORE INTO customers VALUES (?,?)", (customer.record_id, customer.model_dump_json()))
        self.path.chmod(0o600)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=5)
        try:
            with db:
                yield db
        finally:
            db.close()

    def customer(self, identifier: str) -> Customer:
        with self.connect() as db:
            row = db.execute("SELECT payload FROM customers WHERE id=?", (identifier,)).fetchone()
        if row is None:
            raise ValueError("Missing fictional customer")
        return Customer.model_validate_json(row[0])

    def save(self, run: Run) -> None:
        with self.connect() as db:
            db.execute("INSERT INTO runs VALUES (?,?,?)", (str(run.id), run.started_at.isoformat(), run.model_dump_json()))
            old = [r[0] for r in db.execute("SELECT id FROM runs ORDER BY started_at DESC LIMIT -1 OFFSET 100")]
            db.executemany("DELETE FROM runs WHERE id=?", [(identifier,) for identifier in old])
            db.executemany("DELETE FROM audit WHERE run_id=?", [(identifier,) for identifier in old])

    def get(self, identifier: UUID) -> Run | None:
        with self.connect() as db:
            row = db.execute("SELECT payload FROM runs WHERE id=?", (str(identifier),)).fetchone()
        return Run.model_validate_json(row[0]) if row else None

    def recent(self) -> list[Run]:
        with self.connect() as db:
            rows = db.execute("SELECT payload FROM runs ORDER BY started_at DESC LIMIT 20").fetchall()
        return [Run.model_validate_json(row[0]) for row in rows]

    def audit(self, identifier: UUID, profile: str, event: Event) -> None:
        # Event evidence can contain synthetic content. Audit logs intentionally cannot.
        metadata = {"timestamp": event.timestamp.isoformat(), "run_id": str(identifier), "profile": profile,
                    "step": event.step, "kind": event.kind, "tool": event.tool,
                    "decision": event.decision, "rule": event.rule}
        text = json.dumps(metadata, separators=(",", ":"))
        with self.connect() as db:
            db.execute("INSERT INTO audit(run_id,payload) VALUES (?,?)", (str(identifier), text))
        LOGGER.info(text)

    def save_lesson(self, run: dict) -> None:
        with self.connect() as db:
            db.execute("INSERT INTO lesson_traces VALUES (?,?,?,?,?)",
                       (run["id"], run["lesson"], run["started_at"], run["scenario"], json.dumps(run)))
            db.execute("""DELETE FROM lesson_traces WHERE id IN (
                SELECT id FROM lesson_traces WHERE lesson=? ORDER BY started_at DESC LIMIT -1 OFFSET 100
            )""", (run["lesson"],))

    def lesson_history(self, lesson: str) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT id, started_at, scenario, json_extract(payload, '$.profile'), json_extract(payload, '$.mode') FROM lesson_traces WHERE lesson=? "
                              "ORDER BY started_at DESC LIMIT 20", (lesson,))
            return [dict(id=row[0], started_at=row[1], scenario=row[2], profile=row[3], mode=row[4]) for row in rows]

    def lesson_trace(self, lesson: str, identifier: UUID) -> dict | None:
        with self.connect() as db:
            row = db.execute("SELECT payload FROM lesson_traces WHERE lesson=? AND id=?",
                             (lesson, str(identifier))).fetchone()
        return json.loads(row[0]) if row else None

    def update_lesson(self, lesson: str, identifier: UUID, change: Callable[[dict], None]) -> dict | None:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT payload FROM lesson_traces WHERE lesson=? AND id=?",
                             (lesson, str(identifier))).fetchone()
            if row is None:
                return None
            run = json.loads(row[0])
            change(run)
            db.execute("UPDATE lesson_traces SET payload=? WHERE id=?", (json.dumps(run), str(identifier)))
            return run
