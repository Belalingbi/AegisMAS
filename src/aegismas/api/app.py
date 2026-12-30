"""Hardened FastAPI Gateway for AegisMAS."""

from __future__ import annotations

import hmac
import os
import secrets
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from aegismas import __version__
from aegismas.gateway.audit import ImmutableAuditLogger
from aegismas.gateway.security import (
    KillSwitchManager,
    SecurityViolationError,
    TokenBucketRateLimiter,
    WorkloadIdentityManager,
)
from aegismas.graph.orchestrator import AegisOrchestrator
from aegismas.hitl.queue import HITLQueue
from aegismas.mcp_servers.servers import InternalMCPRegistry
from aegismas.memory.rag import TenantIsolatedRAG
from aegismas.models import DataClassification, TrustLevel
from aegismas.policy_client.client import OPAPolicyClient


class RunTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    task: str = Field(..., min_length=1, max_length=8192)
    data_classification: DataClassification = DataClassification.INTERNAL
    require_deploy: bool = False
    hitl_token: str | None = Field(default=None, max_length=2048)
    run_id: str | None = Field(default=None, min_length=4, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")


class IngestDocRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    title: str = Field(..., min_length=1, max_length=256)
    content: str = Field(..., min_length=1, max_length=32768)
    source: str = Field(..., min_length=1, max_length=256)
    trust_level: TrustLevel = TrustLevel.UNTRUSTED


class KillSwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: str = Field(..., pattern=r"^(global|tenant|agent)$")
    action: str = Field(..., pattern=r"^(engage|release)$")
    target_id: str | None = Field(default=None, max_length=64)
    reason: str = Field(default="secops_action", max_length=256)


class HITLApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approver_id: str = Field(..., min_length=2, max_length=128)


def create_app(
    *,
    opa_url: str | None = None,
    admin_api_key: str | None = None,
) -> FastAPI:
    app = FastAPI(
        title="AegisMAS Security Gateway",
        version=__version__,
        description="Zero-Trust Multi-Agent AI Security Platform",
    )

    configured_key = admin_api_key or os.getenv("AEGISMAS_ADMIN_KEY") or secrets.token_urlsafe(32)
    app.state.admin_api_key = configured_key

    audit_logger = ImmutableAuditLogger()
    kill_switch = KillSwitchManager()
    rate_limiter = TokenBucketRateLimiter(rate_per_second=20.0, burst_capacity=40)
    identity_mgr = WorkloadIdentityManager()
    hitl_queue = HITLQueue()
    rag_store = TenantIsolatedRAG()
    mcp_registry = InternalMCPRegistry(rag=rag_store)
    policy_client = OPAPolicyClient(opa_url=opa_url or os.getenv("AEGISMAS_OPA_URL"))

    orchestrator = AegisOrchestrator(
        policy_client=policy_client,
        audit_logger=audit_logger,
        kill_switch=kill_switch,
        rate_limiter=rate_limiter,
        identity_mgr=identity_mgr,
        hitl_queue=hitl_queue,
        mcp_registry=mcp_registry,
    )

    app.state.audit_logger = audit_logger
    app.state.kill_switch = kill_switch
    app.state.hitl_queue = hitl_queue
    app.state.rag_store = rag_store
    app.state.orchestrator = orchestrator

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'none'"
        return response

    def require_admin(x_admin_key: str | None = Header(default=None)) -> None:
        if not x_admin_key or not hmac.compare_digest(x_admin_key, app.state.admin_api_key):
            raise HTTPException(status_code=401, detail="Invalid or missing X-Admin-Key")

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "audit_chain_valid": audit_logger.verify_chain(),
            "kill_switch": kill_switch.status(),
        }

    @app.post("/v1/runs")
    def run_task(req: RunTaskRequest) -> dict[str, Any]:
        try:
            res = orchestrator.execute_task(
                tenant_id=req.tenant_id,
                task=req.task,
                data_classification=req.data_classification,
                require_deploy=req.require_deploy,
                hitl_token=req.hitl_token,
                run_id=req.run_id,
            )
            return {
                "run_id": res.run_id,
                "trace_id": res.trace_id,
                "tenant_id": res.tenant_id,
                "status": res.status,
                "pending_hitl_id": res.pending_hitl_id,
                "output": res.output,
                "security_flags": res.security_flags,
                "steps": res.steps,
            }
        except SecurityViolationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/v1/rag/ingest")
    def ingest_doc(req: IngestDocRequest) -> dict[str, Any]:
        doc = rag_store.ingest(
            tenant_id=req.tenant_id,
            title=req.title,
            content=req.content,
            source=req.source,
            trust_level=req.trust_level,
        )
        return {
            "doc_id": doc.doc_id,
            "tenant_id": doc.tenant_id,
            "trust_level": doc.trust_level.value,
            "quarantined": doc.quarantined,
            "flags": doc.flags,
        }

    @app.get("/v1/hitl", dependencies=[Depends(require_admin)])
    def list_hitl(tenant_id: str | None = None) -> dict[str, Any]:
        reqs = hitl_queue.list_requests(tenant_id=tenant_id)
        return {
            "requests": [
                {
                    "request_id": r.request_id,
                    "tenant_id": r.tenant_id,
                    "run_id": r.run_id,
                    "tool": r.tool,
                    "status": r.status.value,
                    "expires_at": r.expires_at,
                }
                for r in reqs
            ]
        }

    @app.post("/v1/hitl/{request_id}/approve", dependencies=[Depends(require_admin)])
    def approve_hitl(request_id: str, body: HITLApproveRequest) -> dict[str, Any]:
        try:
            token = hitl_queue.approve(request_id, approver_id=body.approver_id)
            return {"request_id": request_id, "status": "approved", "hitl_token": token}
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/kill-switch", dependencies=[Depends(require_admin)])
    def manage_kill_switch(req: KillSwitchRequest) -> dict[str, Any]:
        if req.scope == "global":
            if req.action == "engage":
                kill_switch.engage_global(reason=req.reason)
            else:
                kill_switch.release_global()
        elif req.scope == "tenant":
            if not req.target_id:
                raise HTTPException(status_code=400, detail="target_id required for tenant scope")
            if req.action == "engage":
                kill_switch.kill_tenant(req.target_id, reason=req.reason)
            else:
                kill_switch.revive_tenant(req.target_id)
        elif req.scope == "agent":
            if not req.target_id:
                raise HTTPException(status_code=400, detail="target_id required for agent scope")
            if req.action == "engage":
                kill_switch.kill_agent(req.target_id, reason=req.reason)
            else:
                kill_switch.revive_agent(req.target_id)

        return {"status": "ok", "kill_switch": kill_switch.status()}

    @app.get("/v1/audit", dependencies=[Depends(require_admin)])
    def get_audit(tenant_id: str | None = None, run_id: str | None = None) -> dict[str, Any]:
        return {
            "chain_valid": audit_logger.verify_chain(),
            "entries": audit_logger.get_entries(tenant_id=tenant_id, run_id=run_id),
        }

    return app


app = create_app()
