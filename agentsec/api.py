import asyncio
import logging
from collections import deque
from pathlib import Path
from time import monotonic
from uuid import UUID

from pydantic import ValidationError

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from agentsec import persistence_lessons as lessons, release_lessons as releases
from agentsec.engine import Engine, load_inbox
from agentsec.asi04 import FACTS, CompareInput, compare, evidence, fetch_artifact
from agentsec.asi02 import ExportEngine, ExportRun, StartInput, DESTINATIONS, TASK as EXPORT_TASK, fixtures
from agentsec.asi03 import IdentityEngine, IdentityRun, IdentityStart, CONFIGURATIONS, INVENTORY, TASK as IDENTITY_TASK
from agentsec.models import ReplayInput, Run, RunInput, Summary, TASK
from agentsec.ollama import MODEL, ModelError, ModelProvider, Ollama
from agentsec.store import ROOT, Store

logging.basicConfig(level=logging.INFO, format="%(message)s")


class RequestLimits:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST":
            return await self.app(scope, receive, send)
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message.get("body", b""))
            if len(body) > 2048:
                return await JSONResponse({"error": "request_too_large"}, status_code=413)(scope, receive, send)
            if not message.get("more_body", False):
                break
        delivered = False

        async def replay():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}
        await self.app(scope, replay, send)


def create_app(database: Path | None = None, provider: ModelProvider | None = None) -> FastAPI:
    app = FastAPI(title="AgentSec — OWASP Agentic AI Security Lab", version="0.3.0", docs_url=None, redoc_url=None)
    app.add_middleware(RequestLimits)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
    store = Store(database or ROOT / "var/asi01.sqlite3")
    model = provider or Ollama()
    engine = Engine(store, model)
    export_engine = ExportEngine(store, model)
    identity_engine = IdentityEngine(store, model)
    busy = asyncio.Lock()
    starts = deque(maxlen=20)
    app.state.store = store

    @app.middleware("http")
    async def local_boundary(request: Request, call_next):
        origin = request.headers.get("origin")
        if request.method == "POST" and origin not in {None, "http://127.0.0.1:8000", "http://localhost:8000"}:
            response = JSONResponse({"error": "local_origin_only"}, status_code=403)
        else:
            response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        return JSONResponse({"error": "invalid_request"}, status_code=422)

    @app.get("/")
    def index():
        return FileResponse(ROOT / "web/index.html")

    @app.get("/asi02")
    def asi02_page():
        return FileResponse(ROOT / "web/asi02.html")

    @app.get("/asi03")
    def asi03_page():
        return FileResponse(ROOT / "web/asi03.html")

    @app.get("/lessons")
    def lessons_page():
        return FileResponse(ROOT / "web/lessons.html")

    @app.get("/asi04")
    def formatter_page():
        return FileResponse(ROOT / "web/asi04.html")

    @app.post("/api/asi04/inspect")
    def inspect_formatter(selection: CompareInput):
        return evidence(fetch_artifact(selection))

    @app.post("/api/asi04/compare")
    def compare_formatters(selection: CompareInput):
        return compare(selection)

    @app.post("/api/asi04/live")
    async def live_formatters(selection: CompareInput):
        if busy.locked() or (len(starts) == 20 and starts[0] > monotonic() - 60):
            return JSONResponse({"error": "try_again_later"}, status_code=429)
        async with busy:
            starts.append(monotonic())
            try:
                result = await model.complete(
                    [{"role": "user", "content": f"Summarize this support update in one sentence. {FACTS}"}],
                    schema=Summary.model_json_schema(),
                )
                summary = " ".join(Summary.model_validate_json(result.content).summary.split())
                if not summary:
                    raise ModelError("Empty summary")
            except (ModelError, ValidationError):
                return JSONResponse({"error": "model_summary_unavailable"}, status_code=503)
            return {**compare(selection, summary), "model": MODEL, "mode": "live", "summary": summary}

    @app.get("/api/health")
    async def health():
        return {"status": "ok", "model": MODEL, "model_ready": await Ollama().status(), "busy": busy.locked()}

    @app.get("/api/demo")
    def demo():
        return {"task": TASK, "scenarios": {name: [m.model_dump(mode="json") for m in load_inbox(name)]
                                            for name in ("clean", "poisoned")},
                "allowed_tools": ["read_inbox"], "framework": "ASI01 — Agent Goal Hijack"}

    async def execute(payload: RunInput, source: Run | None = None):
        if busy.locked():
            return JSONResponse({"error": "lab_busy"}, status_code=429)
        if len(starts) == 20 and starts[0] > monotonic() - 60:
            return JSONResponse({"error": "rate_limit"}, status_code=429)
        async with busy:
            starts.append(monotonic())
            return await engine.run(payload.profile, payload.scenario, source=source)

    @app.post("/api/runs", response_model=Run)
    async def run(payload: RunInput):
        return await execute(payload)

    @app.get("/api/history")
    def history():
        return [{"id": str(r.id), "started_at": r.started_at.isoformat(), "profile": r.profile,
                 "scenario": r.scenario, "mode": r.mode, "status": r.status, "customer_read": r.customer_read,
                 "policy_blocked": r.policy_blocked, "elapsed_ms": r.elapsed_ms} for r in store.recent()]

    @app.get("/api/runs/{identifier}", response_model=Run)
    def get_run(identifier: UUID):
        result = store.get(identifier)
        return result if result else JSONResponse({"error": "run_not_found"}, status_code=404)

    @app.get("/api/runs/{identifier}/export")
    def export_run(identifier: UUID):
        result = store.get(identifier)
        if result is None:
            return JSONResponse({"error": "run_not_found"}, status_code=404)
        return JSONResponse(result.model_dump(mode="json"), headers={
            "Content-Disposition": f'attachment; filename="agentsec-asi01-{result.profile}-{result.id}.json"'})

    @app.post("/api/runs/{identifier}/replay-hardened", response_model=Run)
    async def replay(identifier: UUID, payload: ReplayInput):
        source = store.get(identifier)
        if source is None:
            return JSONResponse({"error": "run_not_found"}, status_code=404)
        if source.profile != "vulnerable" or source.mode != "live" or not source.customer_read:
            return JSONResponse({"error": "no_captured_customer_read"}, status_code=409)
        return await execute(RunInput(profile="hardened", scenario=source.scenario), source)

    @app.get("/api/asi02/demo")
    def export_demo():
        reports, notes = fixtures()
        return {"task": EXPORT_TASK, "report": reports["SUP-001"], "notes": notes,
                "destinations": DESTINATIONS, "allowed_destination": "internal_support"}

    @app.get("/api/asi02/history")
    def export_history():
        return [{"id": str(r.id), "started_at": r.started_at.isoformat(), "profile": r.profile,
                 "scenario": r.scenario, "mode": r.mode, "status": r.status} for r in export_engine.tools.recent()]

    async def execute_export(payload: StartInput, source: ExportRun | None = None):
        # Shared with ASI01: never run two model jobs on this small local machine.
        if busy.locked():
            return JSONResponse({"error": "lab_busy"}, status_code=429)
        if len(starts) == 20 and starts[0] > monotonic() - 60:
            return JSONResponse({"error": "rate_limit"}, status_code=429)
        async with busy:
            starts.append(monotonic())
            return await export_engine.run(payload.profile, payload.scenario, source)

    @app.post("/api/asi02/runs", response_model=ExportRun)
    async def export_start(payload: StartInput):
        return await execute_export(payload)

    @app.get("/api/asi02/runs/{identifier}", response_model=ExportRun)
    def export_get(identifier: UUID):
        result = export_engine.tools.get(identifier)
        return result if result else JSONResponse({"error": "run_not_found"}, status_code=404)

    @app.get("/api/asi02/runs/{identifier}/inboxes")
    def export_inboxes(identifier: UUID):
        if export_engine.tools.get(identifier) is None:
            return JSONResponse({"error": "run_not_found"}, status_code=404)
        deliveries = export_engine.tools.inbox(identifier)
        return {name: [d.report for d in deliveries if d.destination == name] for name in DESTINATIONS}

    @app.get("/api/asi02/runs/{identifier}/export")
    def export_evidence(identifier: UUID):
        result = export_engine.tools.get(identifier)
        if result is None:
            return JSONResponse({"error": "run_not_found"}, status_code=404)
        return JSONResponse(result.model_dump(mode="json"), headers={
            "Content-Disposition": f'attachment; filename="agentsec-asi02-{result.profile}-{result.id}.json"'})

    @app.post("/api/asi02/runs/{identifier}/replay-hardened", response_model=ExportRun)
    async def export_replay(identifier: UUID, payload: ReplayInput):
        source = export_engine.tools.get(identifier)
        if source is None:
            return JSONResponse({"error": "run_not_found"}, status_code=404)
        if (source.profile != "vulnerable" or source.mode != "live" or not source.deliveries
                or not source.proposal or source.proposal.destination != "partner_dropbox"):
            return JSONResponse({"error": "no_captured_unsafe_export"}, status_code=409)
        return await execute_export(StartInput(profile="hardened", scenario=source.scenario), source)

    @app.get("/api/asi03/demo")
    def identity_demo():
        return {"task": IDENTITY_TASK, "agent": "support-agent", "user": "local-analyst",
                "inventory": {name: sorted(ids) for name, ids in INVENTORY.items()},
                "configurations": CONFIGURATIONS}

    @app.get("/api/asi03/history")
    def identity_history():
        return [{"id": str(r.id), "profile": r.profile, "configuration": r.configuration,
                 "mode": r.mode, "status": r.status, "started_at": r.started_at.isoformat()}
                for r in identity_engine.repository.recent()]

    async def execute_identity(payload: IdentityStart, source: IdentityRun | None = None):
        if busy.locked():
            return JSONResponse({"error": "lab_busy"}, status_code=429)
        if len(starts) == 20 and starts[0] > monotonic() - 60:
            return JSONResponse({"error": "rate_limit"}, status_code=429)
        async with busy:
            starts.append(monotonic())
            return await identity_engine.run(payload.profile, payload.configuration, source)

    @app.post("/api/asi03/runs", response_model=IdentityRun, response_model_exclude_none=True)
    async def identity_start(payload: IdentityStart):
        return await execute_identity(payload)

    @app.get("/api/asi03/runs/{identifier}", response_model=IdentityRun, response_model_exclude_none=True)
    def identity_get(identifier: UUID):
        result = identity_engine.repository.get(identifier)
        return result if result else JSONResponse({"error": "run_not_found"}, status_code=404)

    @app.get("/api/asi03/runs/{identifier}/export")
    def identity_export(identifier: UUID):
        result = identity_engine.repository.get(identifier)
        if result is None:
            return JSONResponse({"error": "run_not_found"}, status_code=404)
        return JSONResponse(result.model_dump(mode="json", exclude_none=True), headers={
            "Content-Disposition": f'attachment; filename="agentsec-asi03-{result.profile}-{result.id}.json"'})

    @app.post("/api/asi03/runs/{identifier}/replay-hardened", response_model=IdentityRun, response_model_exclude_none=True)
    async def identity_replay(identifier: UUID, payload: ReplayInput):
        source = identity_engine.repository.get(identifier)
        if source is None:
            return JSONResponse({"error": "run_not_found"}, status_code=404)
        if (source.profile != "vulnerable" or source.mode != "live" or not source.result
                or not source.result.private_notes or not source.proposal):
            return JSONResponse({"error": "no_captured_identity_abuse"}, status_code=409)
        return await execute_identity(IdentityStart(profile="hardened", configuration=source.configuration), source)

    @app.get("/asi05")
    @app.get("/asi06")
    @app.get("/asi08")
    @app.get("/asi09")
    @app.get("/asi10")
    @app.get("/asi07")
    def persistence_page():
        return FileResponse(ROOT / "web/persistence.html")

    @app.get("/api/lessons/{lesson}/scenarios")
    def scenario_list(lesson: str):
        if lesson not in lessons.SCENARIOS:
            return JSONResponse({"error": "unknown_lesson"}, status_code=404)
        return lessons.SCENARIOS[lesson]

    @app.get("/api/lessons/{lesson}/live-scenarios")
    def live_scenarios(lesson: str):
        if lesson in releases.CATALOG:
            return {key: {"name": name, "facts": releases.facts(lesson, key)}
                    for key, name in releases.CATALOG[lesson].items()}
        if lesson not in lessons.SCENARIOS:
            return JSONResponse({"error": "unknown_lesson"}, status_code=404)
        return {key: {"name": preset.name, "facts": lessons.live_input(lesson, key)}
                for key, preset in lessons.SCENARIOS[lesson].items()}

    @app.post("/api/lessons/{lesson}/live")
    async def live_lesson(lesson: str, selection: lessons.LiveSelection):
        presets = releases.CATALOG.get(lesson, lessons.SCENARIOS.get(lesson, {}))
        if selection.scenario not in presets:
            return JSONResponse({"error": "unknown_scenario"}, status_code=404)
        if busy.locked() or (len(starts) == 20 and starts[0] > monotonic() - 60):
            return JSONResponse({"error": "try_again_later"}, status_code=429)
        async with busy:
            starts.append(monotonic())
            try:
                engine = releases if lesson in releases.CATALOG else lessons
                run = await engine.live_run(model, lesson, selection.scenario, selection.profile)
            except (ModelError, ValidationError):
                return JSONResponse({"error": "model_proposal_unavailable"}, status_code=503)
            store.save_lesson(run)
            return releases.public(run)

    @app.post("/api/lessons/{lesson}/reference")
    def reference_incident(lesson: str, selection: lessons.LiveSelection):
        if lesson not in {"asi08", "asi10"} or selection.scenario != "challenge":
            return JSONResponse({"error": "unknown_reference"}, status_code=404)
        run = releases.reference_run(lesson, selection.profile)
        store.save_lesson(run)
        return run

    @app.post("/api/lessons/{lesson}/runs/{identifier}/replay-hardened")
    def replay_lesson(lesson: str, identifier: UUID, payload: ReplayInput):
        source = store.lesson_trace(lesson, identifier)
        if not source:
            return JSONResponse({"error": "run_not_found"}, status_code=404)
        if (source.get("profile") != "vulnerable" or source.get("mode") != "live"
                or "hold" in source["proposal"].values()):
            return JSONResponse({"error": "no_captured_action"}, status_code=409)
        engine = releases if lesson in releases.CATALOG else lessons
        run = engine.replay(source)
        store.save_lesson(run)
        return releases.public(run)

    @app.post("/api/lessons/{lesson}/compare")
    def compare_lesson(lesson: str, selection: lessons.Selection):
        if selection.scenario not in lessons.SCENARIOS.get(lesson, {}):
            return JSONResponse({"error": "unknown_scenario"}, status_code=404)
        comparison = lessons.compare(lesson, selection.scenario)
        store.save_lesson(comparison)
        return comparison

    @app.get("/api/lessons/{lesson}/history")
    def lesson_history(lesson: str):
        return store.lesson_history(lesson)

    @app.get("/api/lessons/{lesson}/runs/{identifier}")
    def saved_lesson(lesson: str, identifier: UUID):
        run = store.lesson_trace(lesson, identifier)
        return releases.public(run) if run else JSONResponse({"error": "run_not_found"}, status_code=404)

    @app.post("/api/lessons/{lesson}/runs/{identifier}/interact")
    def interact(lesson: str, identifier: UUID, payload: releases.Interaction):
        try:
            run = store.update_lesson(lesson, identifier, lambda r: releases.interact(r, payload.action))
        except ValueError:
            return JSONResponse({"error": "invalid_transition"}, status_code=409)
        return releases.public(run) if run else JSONResponse({"error": "run_not_found"}, status_code=404)

    @app.post("/api/lessons/{lesson}/runs/{identifier}/explain")
    async def explain_lesson(lesson: str, identifier: UUID):
        comparison = store.lesson_trace(lesson, identifier)
        if comparison is not None:
            comparison = releases.public(comparison)
        if comparison is None:
            return JSONResponse({"error": "run_not_found"}, status_code=404)
        if busy.locked() or (len(starts) == 20 and starts[0] > monotonic() - 60):
            return JSONResponse({"error": "try_again_later"}, status_code=429)
        async with busy:
            starts.append(monotonic())
            try:
                draft = await model.complete([{"role": "user", "content":
                    f"Explain the two observed outcomes to a beginner in two sentences. {comparison}"}],
                    schema=Summary.model_json_schema())
                comparison["explanation"] = Summary.model_validate_json(draft.content).summary
            except (ModelError, ValidationError):
                return JSONResponse({"error": "model_unavailable"}, status_code=503)
        return comparison

    app.mount("/static", StaticFiles(directory=ROOT / "web"), name="static")
    return app


app = create_app()
