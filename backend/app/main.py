from __future__ import annotations

import csv
import hashlib
import hmac
import io
import os
import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response

try:
    from .models import (
        FeedbackRecord,
        Finding,
        FindingActionRequest,
        LearningRun,
        PatchBundle,
        RulePack,
        Scan,
        ScanRequest,
    )
    from .pipeline import build_scan
    from .sarif import to_sarif
    from .store import store
except ImportError:  # Allows running as `python app/main.py` from backend/.
    backend_root = Path(__file__).resolve().parents[1]
    if str(backend_root) not in sys.path:
        sys.path.insert(0, str(backend_root))
    from app.models import (
        FeedbackRecord,
        Finding,
        FindingActionRequest,
        LearningRun,
        PatchBundle,
        RulePack,
        Scan,
        ScanRequest,
    )
    from app.pipeline import build_scan
    from app.sarif import to_sarif
    from app.store import store

app = FastAPI(
    title="SecureScope API",
    description="Typed REST + GraphQL API for the seven-stage SecureScope workflow.",
    version="0.1.0",
)

cors_origins = [
    value.strip()
    for value in os.environ.get("SECURESCOPE_CORS_ORIGINS", "").split(",")
    if value.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_origin_regex=r"http://(localhost|127\.0\.0\.1):\d+",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def api_authentication(request: Request, call_next):
    configured = {
        value.strip()
        for value in os.environ.get("SECURESCOPE_API_KEYS", "").split(",")
        if value.strip()
    }
    exempt = (
        request.method == "OPTIONS"
        or request.url.path in {"/", "/health", "/docs", "/openapi.json"}
        or request.url.path.startswith("/redoc")
        or request.url.path.startswith("/webhooks/")
        or request.url.path.startswith("/v1/webhooks/")
    )
    if configured and not exempt:
        authorization = request.headers.get("authorization", "")
        bearer = authorization.removeprefix("Bearer ").strip()
        candidate = request.headers.get("x-api-key") or bearer
        if not candidate or not any(
            hmac.compare_digest(candidate, expected) for expected in configured
        ):
            return JSONResponse({"detail": "Invalid or missing API key."}, status_code=401)
    return await call_next(request)


# Stage 06: optional GraphQL endpoint. Guarded so a missing strawberry install
# never breaks the REST service.
def _mount_graphql() -> bool:
    try:
        from strawberry.fastapi import GraphQLRouter

        try:
            from .graphql_api import schema as graphql_schema
        except ImportError:
            from app.graphql_api import schema as graphql_schema  # type: ignore

        app.include_router(GraphQLRouter(graphql_schema), prefix="/graphql")
        return True
    except Exception:  # pragma: no cover - optional dependency
        return False


GRAPHQL_ENABLED = _mount_graphql()


@app.get("/health")
def health() -> dict[str, object]:
    return {
        "status": "ok",
        "service": "securescope-api",
        "version": app.version,
        "graphql": GRAPHQL_ENABLED,
        "storage": "sqlite",
    }


@app.get("/v1/scans", response_model=list[Scan])
def list_scans(limit: int = 100) -> list[Scan]:
    return store.list(limit=limit)


@app.get("/v1/scans/latest", response_model=Scan)
def latest_scan() -> Scan:
    latest = store.latest()
    if latest is None:
        raise HTTPException(status_code=404, detail="No scans have been run.")
    return latest


@app.get("/v1/scans/{scan_id}", response_model=Scan)
def get_scan(scan_id: str) -> Scan:
    scan = store.get(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@app.get("/v1/scans/{scan_id}/sarif")
def get_scan_sarif(scan_id: str) -> JSONResponse:
    scan = store.get(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return JSONResponse(content=to_sarif(scan))


@app.get("/v1/scans/{scan_id}/report")
def get_scan_report(scan_id: str, format: str = "json") -> Response:
    scan = get_scan(scan_id)
    normalized = format.lower()
    if normalized == "json":
        return JSONResponse(content=scan.model_dump(by_alias=True, mode="json"))
    if normalized == "sarif":
        return JSONResponse(content=to_sarif(scan))
    if normalized == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "id",
                "severity",
                "score",
                "reachable",
                "rule",
                "file",
                "line",
                "title",
                "action",
            ]
        )
        for finding in scan.findings:
            writer.writerow(
                [
                    finding.id,
                    finding.severity.value,
                    finding.score,
                    finding.reachable,
                    finding.rule_id,
                    finding.file,
                    finding.line,
                    finding.title,
                    finding.action.value if finding.action else "",
                ]
            )
        return PlainTextResponse(
            output.getvalue(),
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="{scan.id}.csv"'
            },
        )
    raise HTTPException(status_code=400, detail="Format must be json, sarif, or csv.")


@app.get("/v1/scans/{scan_id}/patches", response_model=list[PatchBundle])
def list_patches(scan_id: str) -> list[PatchBundle]:
    return get_scan(scan_id).patches


@app.get("/v1/scans/{scan_id}/patches/{patch_id}", response_model=PatchBundle)
def get_patch(scan_id: str, patch_id: str) -> PatchBundle:
    for patch in get_scan(scan_id).patches:
        if patch.id == patch_id:
            return patch
    raise HTTPException(status_code=404, detail="Patch not found.")


@app.post("/v1/scans", response_model=Scan, status_code=201)
def create_scan(request: ScanRequest) -> Scan:
    try:
        scan = build_scan(request)
    except (RuntimeError, ValueError, TimeoutError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return store.add(scan)


@app.get("/v1/findings", response_model=list[Finding])
def list_findings(scan_id: str | None = None) -> list[Finding]:
    if scan_id:
        return get_scan(scan_id).findings
    return latest_scan().findings


@app.post("/v1/findings/{finding_id}/action", response_model=FeedbackRecord)
def record_finding_action(
    finding_id: str, request: FindingActionRequest
) -> FeedbackRecord:
    record = store.record_action(
        finding_id, request.action, request.reason, actor=request.actor
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return record


@app.get("/v1/feedback", response_model=list[FeedbackRecord])
def list_feedback(limit: int = 200) -> list[FeedbackRecord]:
    return store.list_feedback(limit=limit)


@app.post("/v1/learning/run", response_model=LearningRun)
def run_learning() -> LearningRun:
    return store.run_learning()


@app.post("/v1/webhooks/feedback", response_model=FeedbackRecord)
async def feedback_webhook(request: Request) -> FeedbackRecord:
    body = await request.body()
    secret = os.environ.get("SECURESCOPE_WEBHOOK_SECRET", "")
    if secret:
        provided = request.headers.get("x-securescope-signature", "")
        expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided.removeprefix("sha256="), expected):
            raise HTTPException(status_code=401, detail="Invalid webhook signature.")
    try:
        payload = await request.json()
        finding_id = str(payload["finding_id"])
        action = payload["action"]
        actor = str(payload.get("actor") or "webhook")
        reason = payload.get("reason")
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid feedback payload.") from exc
    try:
        action_request = FindingActionRequest(
            action=action, actor=actor, reason=reason
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    record = store.record_action(
        finding_id,
        action_request.action,
        action_request.reason,
        actor=action_request.actor,
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return record


@app.get("/v1/rule-pack", response_model=RulePack)
def rule_pack() -> RulePack:
    return store.rule_pack()
