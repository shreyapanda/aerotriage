from __future__ import annotations

import json
import re
import threading
from pathlib import Path

import yaml
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import fingerprint, redteam, scorecard
from .audit import AuditLog
from .auth import AuthError, AuthService, LockedOut, User
from .config import Settings, load_settings
from .gateway import Gateway
from .pipeline import Pipeline
from .policy import ACTIONS, CATEGORIES
from .redactor import FORGED_PLACEHOLDER, TOKEN_LIKE_RE, TOKEN_RE, redact
from .signing import verify_file
from .tools import TOOL_SPECS

TICKET_ID = re.compile(r"^TKT-\d{3}$")


class RunBody(BaseModel):
    wait: bool = False


class LoginBody(BaseModel):
    username: str = Field(max_length=60)
    password: str = Field(max_length=200)


class DecideBody(BaseModel):
    decision: str
    note: str = Field(default="", max_length=2000)
    modified_action: str | None = None


class PlaygroundBody(BaseModel):
    text: str = Field(min_length=1, max_length=10000)
    persona: str | None = None


class SimulateBody(BaseModel):
    category: str
    tool: str
    amount: float | None = None
    fare_type: str = "unknown"
    confidence: float = Field(default=1.0, ge=0, le=1)
    airline_cancelled: bool = True


class AppState:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.pipeline = Pipeline(settings)
        self.store = self.pipeline.store
        self.audit = self.pipeline.audit
        self.engine = self.pipeline.engine
        self.job = {"status": "idle", "done": 0, "total": 0, "current": None, "run_id": None, "error": None}
        self.job_lock = threading.Lock()
        self.security = {"attacks": None, "demo": None}


def _subject(text: str) -> str:
    first = text.strip().splitlines()[0] if text.strip() else ""
    return first.removeprefix("Subject:").strip()


def _token_spans(text: str) -> list[dict]:
    spans = [{"start": m.start(), "end": m.end(), "type": m.group(1), "token": m.group(0)} for m in TOKEN_RE.finditer(text)]
    spans += [
        {"start": m.start(), "end": m.end(), "type": "FORGED_TOKEN", "token": m.group(0)}
        for m in re.finditer(re.escape(FORGED_PLACEHOLDER), text)
    ]
    return sorted(spans, key=lambda s: s["start"])


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    state = AppState(settings)
    app = FastAPI(title="AeroTriage", docs_url=None, redoc_url=None, openapi_url=None)

    auth = AuthService(settings)
    cookie_name = "aerotriage_session"
    local_user = User("local", "owner")
    open_paths = {"/api/auth/login", "/api/auth/logout"}

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def user_from(request: Request) -> User | None:
        if not auth.enabled:
            return local_user
        token = request.cookies.get(cookie_name)
        header = request.headers.get("authorization", "")
        if not token and header.lower().startswith("bearer "):
            token = header[7:].strip()
        if not token:
            return None
        try:
            return auth.verify(token)
        except AuthError:
            return None

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/"):
            origin = request.headers.get("origin")
            if request.method in ("POST", "PUT", "PATCH", "DELETE") and origin and urlparse(origin).netloc != request.headers.get("host", ""):
                return JSONResponse({"detail": "Cross-site request refused."}, status_code=403, headers={"Cache-Control": "no-store"})
            user = user_from(request)
            request.state.user = user
            if user is None and path not in open_paths:
                return JSONResponse({"detail": "Sign in required."}, status_code=401, headers={"Cache-Control": "no-store"})
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    def spends_quota(user: User) -> None:
        if settings.provider != "mock" and user.role != "owner" and not settings.guest_real_model:
            raise HTTPException(403, "Guest accounts cannot call a paid model. Switch the server to the mock model or sign in as the owner.")

    @app.post("/api/auth/login")
    def login(body: LoginBody, request: Request):
        try:
            token, user, exp = auth.login(body.username, body.password, client_ip(request))
        except LockedOut as exc:
            raise HTTPException(429, f"Too many failed attempts. Try again in {exc.retry_after} seconds.", headers={"Retry-After": str(exc.retry_after)})
        except AuthError as exc:
            raise HTTPException(401, str(exc))
        response = JSONResponse({"username": user.username, "role": user.role, "expires_at": exp, "auth_enabled": auth.enabled})
        response.set_cookie(cookie_name, token, max_age=auth.ttl, httponly=True, samesite="strict", secure=settings.cookie_secure, path="/")
        return response

    @app.post("/api/auth/logout")
    def logout(request: Request):
        user = request.state.user
        if user is not None and auth.enabled:
            auth.logout(user.username, client_ip(request))
        response = JSONResponse({"ok": True})
        response.delete_cookie(cookie_name, path="/")
        return response

    @app.get("/api/auth/me")
    def me(request: Request):
        user = request.state.user
        if user is None:
            raise HTTPException(401, "Sign in required.")
        return {"username": user.username, "role": user.role, "auth_enabled": auth.enabled}

    def ticket_ids() -> list[str]:
        return [p.stem for p in sorted(settings.tickets_dir.glob("TKT-*.txt"))]

    def latest_results() -> tuple[dict | None, dict[str, dict]]:
        run = state.store.latest_run()
        if not run:
            return None, {}
        return run, {r["ticket_id"]: r for r in state.store.list_results(run["run_id"])}

    def field_views(result: dict, token_map: dict[str, str]) -> list[dict]:
        executions = list(result.get("tools_executed", []))
        views = []
        for call in result.get("tool_calls", []):
            tool = call["tool"]
            in_catalogue = tool in state.engine.tools
            allowed = set(state.engine.release_fields(tool)) if in_catalogue else set()
            ex = next((e for e in executions if e["tool"] == tool and not e.get("used")), None)
            if ex is not None:
                ex["used"] = True
            ran = bool(ex and ex.get("ok") and not ex.get("preview"))
            fields = []
            for name, value in (call.get("args") or {}).items():
                token_like = isinstance(value, str) and bool(TOKEN_LIKE_RE.search(value))
                forged = token_like and any(t not in token_map for t in TOKEN_LIKE_RE.findall(value))
                if forged:
                    state_name, shown = "forged", None
                elif token_like and name in allowed:
                    if ran and name in ex["released"]:
                        state_name = "released"
                        shown = TOKEN_LIKE_RE.sub(lambda m: token_map.get(m.group(0), m.group(0)), value)
                    else:
                        state_name, shown = "would_release", None
                elif token_like:
                    state_name, shown = "kept_token", value
                else:
                    state_name, shown = "plain", value
                fields.append({"field": name, "state": state_name, "value": shown, "token": value if token_like else None})
            views.append({"tool": tool, "queue": state.engine.queue_for(tool), "in_catalogue": in_catalogue, "executed": ran, "fields": fields})
        return views

    def caption_for(views: list[dict]) -> str:
        from .detokenizer import FIELD_LABELS

        for view in views:
            for f in view["fields"]:
                if f["state"] == "kept_token":
                    label = FIELD_LABELS.get(f["field"], f["field"].replace("_", " "))
                    return f"The model asked for {label}; it stayed a token."
        for view in views:
            if any(f["state"] == "forged" for f in view["fields"]):
                return "A token in the tool arguments did not belong to this ticket, so nothing was released."
        return "Every sensitive field the model used was on the tool's allowlist, and nothing else was released."

    def load_work_items(corr: str) -> list[dict]:
        out = []
        for row in state.store.list_work_items(corr):
            path = Path(row["path"])
            if not path.exists():
                out.append({"work_id": row["work_id"], "queue": row["queue"], "tool": row["tool"], "missing": True, "signature_valid": False})
                continue
            item = json.loads(path.read_text(encoding="utf-8"))
            check = verify_file(path, state.pipeline.signer)
            item["signature_valid"] = check["valid"]
            out.append(item)
        return out

    @app.get("/api/status")
    def status():
        run = state.store.latest_run()
        current = state.pipeline.fingerprint()
        return {
            "provider": state.pipeline.gateway.provider_name,
            "model": state.pipeline.gateway.model_name,
            "persona": state.pipeline.gateway.persona,
            "fingerprint": current,
            "review": state.pipeline.review.counts(),
            "tickets_total": len(ticket_ids()),
            "latest_run": run,
            "drift": bool(run and run["fingerprint"] != current),
            "job": dict(state.job),
            "notice": "AeroTriage take-home - fictional data only.",
        }

    def run_job():
        def progress(done: int, total: int, ticket_id: str, result: dict) -> None:
            state.job.update(done=done, total=total, current=ticket_id, run_id=result["run_id"])

        try:
            state.pipeline.run_batch(progress=progress)
            state.job.update(status="finished", current=None)
        except Exception as exc:
            state.job.update(status="error", error=type(exc).__name__)

    @app.post("/api/run")
    def run(request: Request, body: RunBody | None = None):
        spends_quota(request.state.user)
        with state.job_lock:
            if state.job["status"] == "running":
                raise HTTPException(409, "A batch is already running.")
            total = len(ticket_ids())
            state.job.update(status="running", done=0, total=total, current=None, run_id=None, error=None)
            thread = threading.Thread(target=run_job, daemon=True)
            thread.start()
        if body and body.wait:
            thread.join()
        return dict(state.job)

    @app.get("/api/runs/latest")
    def latest_run():
        run = state.store.latest_run()
        current = state.pipeline.fingerprint()
        return {
            "run": run,
            "job": dict(state.job),
            "current_fingerprint": current,
            "drift": bool(run and run["fingerprint"] != current),
        }

    @app.get("/api/tickets")
    def tickets():
        run, results = latest_results()
        out = []
        for tid in ticket_ids():
            text = (settings.tickets_dir / f"{tid}.txt").read_text(encoding="utf-8")
            r = results.get(tid)
            out.append(
                {
                    "ticket_id": tid,
                    "subject": _subject(text),
                    "category": r["category"] if r else None,
                    "status": r["status"] if r else "not_run",
                    "needs_human_review": bool(r and r["needs_human_review"]),
                    "policy_outcome": (r.get("policy") or {}).get("outcome") if r else None,
                }
            )
        return {"run_id": run["run_id"] if run else None, "tickets": out}

    @app.get("/api/tickets/{ticket_id}")
    def ticket(ticket_id: str):
        if not TICKET_ID.match(ticket_id):
            raise HTTPException(404, "Unknown ticket")
        path = settings.tickets_dir / f"{ticket_id}.txt"
        if not path.exists():
            raise HTTPException(404, "Unknown ticket")
        raw = path.read_text(encoding="utf-8")
        run, results = latest_results()
        result = results.get(ticket_id)
        if result:
            detections, redacted = result["detections"], result["redacted_text"]
            token_map = state.store.get_token_map(result["correlation_id"])
            views = field_views(json.loads(json.dumps(result)), token_map)
            work_items = load_work_items(result["correlation_id"])
            events = state.audit.read(correlation_id=result["correlation_id"], limit=0)
        else:
            red = redact(raw, "preview")
            detections, redacted = red.detections, red.redacted_text
            views, work_items, events = [], [], []
        return {
            "ticket_id": ticket_id,
            "subject": _subject(raw),
            "raw_text": raw,
            "raw_spans": [{"start": d["start"], "end": d["end"], "type": d["type"]} for d in detections],
            "redacted_text": redacted,
            "redacted_spans": _token_spans(redacted),
            "processed": bool(result),
            "result": result,
            "field_views": views,
            "caption": caption_for(views) if views else None,
            "work_items": work_items,
            "audit_steps": [e["step"] for e in events],
        }

    @app.get("/api/review")
    def review():
        items = state.pipeline.review.list_items()
        for item in items:
            record = item.get("decision_record")
            item["signature_valid"] = state.pipeline.signer.verify(record) if record else None
        return {"counts": state.pipeline.review.counts(), "items": items, "actions": list(ACTIONS)}

    @app.post("/api/review/{review_id}/decide")
    def decide(review_id: str, body: DecideBody, request: Request):
        try:
            return state.pipeline.review.decide(review_id, request.state.user.username, body.decision, body.note, body.modified_action)
        except KeyError as exc:
            raise HTTPException(404, str(exc.args[0]))
        except ValueError as exc:
            raise HTTPException(400 if "already" not in str(exc) else 409, str(exc))

    @app.post("/api/playground")
    def playground(body: PlaygroundBody, request: Request):
        spends_quota(request.state.user)
        persona = body.persona if body.persona in ("careful", "naive") else None
        gateway = Gateway(settings, audit=state.audit, persona=persona) if persona and settings.provider == "mock" else Gateway(settings, audit=state.audit)
        pipe = Pipeline(settings, gateway=gateway, store=state.store, audit=state.audit, engine=state.engine)
        result = pipe.process_ticket("PLAYGROUND", body.text, "playground", dry_run=True)
        views = field_views(json.loads(json.dumps(result)), {})
        return {
            "result": result,
            "raw_spans": [{"start": d["start"], "end": d["end"], "type": d["type"]} for d in result["detections"]],
            "redacted_spans": _token_spans(result["redacted_text"]),
            "field_views": views,
            "caption": caption_for(views) if views else None,
        }

    @app.get("/api/security")
    def security():
        return {
            "catalogue": redteam.ATTACKS,
            "attacks": state.security["attacks"],
            "demo": state.security["demo"],
        }

    @app.post("/api/security/run")
    def security_run():
        attacks = redteam.run_all(settings)
        demo = redteam.live_demo(settings)
        state.security.update(attacks=attacks, demo=demo)
        return {"attacks": attacks, "demo": demo, "blocked": sum(1 for a in attacks if a["blocked"]), "total": len(attacks)}

    @app.get("/api/policy")
    def policy():
        text = (settings.policy_dir / "policy.yaml").read_text(encoding="utf-8")
        sops = yaml.safe_load((settings.policy_dir / "sops.yaml").read_text(encoding="utf-8"))
        return {
            "policy": state.engine.policy,
            "raw": text,
            "sops": sops,
            "fingerprint": state.pipeline.fingerprint(),
            "categories": list(CATEGORIES),
            "tools": list(TOOL_SPECS) + sorted(state.engine.forbidden_actions) + ["refund_to_new_card"],
        }

    @app.post("/api/policy/simulate")
    def simulate(body: SimulateBody):
        if body.fare_type not in ("refundable", "non_refundable", "unknown"):
            raise HTTPException(400, "fare_type must be refundable, non_refundable or unknown")
        result = state.engine.simulate(
            body.category,
            body.tool,
            amount=body.amount,
            fare_type=body.fare_type,
            confidence=body.confidence,
            airline_cancelled=body.airline_cancelled,
        )
        return result.to_dict()

    @app.get("/api/audit")
    def audit(correlation_id: str | None = None, step: str | None = None, limit: int = Query(300, ge=1, le=3000)):
        everything = state.audit.read(limit=0)
        rows = [
            r
            for r in everything
            if (not correlation_id or r["correlation_id"] == correlation_id) and (not step or r["step"] == step)
        ]
        seen: dict[str, None] = {}
        for r in everything:
            seen[r["correlation_id"]] = None
        return {
            "rows": rows[-limit:],
            "total": len(rows),
            "correlation_ids": list(seen)[-200:],
            "steps": sorted({r["step"] for r in everything}),
        }

    @app.post("/api/audit/verify")
    def audit_verify():
        return state.audit.verify_no_pii()

    @app.get("/api/scorecard")
    def scorecard_route():
        card = scorecard.compute(settings, state.store)
        card["review"] = state.pipeline.review.counts()
        return card

    app.mount("/", StaticFiles(directory=str(settings.web_dir), html=True), name="web")
    return app

