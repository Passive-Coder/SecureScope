from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

try:
    from .models import (
        FeedbackRecord,
        Finding,
        FindingActionRequest,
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
app.add_middleware(
    CORSMiddleware,
    allow_origins=[],
    allow_origin_regex=r"http://(localhost|127\.0\.0\.1):\d+",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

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
    return {"status": "ok", "service": "securescope-api", "graphql": GRAPHQL_ENABLED}


@app.get("/v1/scans", response_model=list[Scan])
def list_scans() -> list[Scan]:
    return store.list()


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
    record = store.record_action(finding_id, request.action, request.reason)
    if record is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return record


@app.get("/v1/rule-pack", response_model=RulePack)
def rule_pack() -> RulePack:
    return store.rule_pack()
