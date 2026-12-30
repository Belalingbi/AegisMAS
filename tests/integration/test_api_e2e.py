"""Integration tests for the hardened AegisMAS FastAPI Gateway."""

from fastapi.testclient import TestClient

from aegismas.api.app import create_app


def test_api_end_to_end_and_security_headers() -> None:
    app = create_app(admin_api_key="super-secret-admin-key")
    client = TestClient(app)

    # 1. Health & security headers
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"
    assert h.headers["X-Content-Type-Options"] == "nosniff"
    assert h.headers["X-Frame-Options"] == "DENY"
    assert h.headers["Content-Security-Policy"] == "default-src 'none'"

    # 2. Admin endpoint rejects missing/wrong key
    unauth = client.get("/v1/audit")
    assert unauth.status_code == 401

    # 3. Nominal task run
    run = client.post(
        "/v1/runs",
        json={"tenant_id": "acme-prod", "task": "Review security baseline"},
    )
    assert run.status_code == 200
    assert run.json()["status"] == "completed"
    assert len(run.json()["steps"]) == 3

    # 4. HITL escalation & approval flow
    hitl_run = client.post(
        "/v1/runs",
        json={"tenant_id": "acme-prod", "task": "Deploy patch", "require_deploy": True},
    )
    assert hitl_run.status_code == 200
    data = hitl_run.json()
    assert data["status"] == "pending_hitl"
    hitl_id = data["pending_hitl_id"]

    approve = client.post(
        f"/v1/hitl/{hitl_id}/approve",
        headers={"X-Admin-Key": "super-secret-admin-key"},
        json={"approver_id": "belalingbi@gmail.com"},
    )
    assert approve.status_code == 200
    hitl_token = approve.json()["hitl_token"]

    resumed = client.post(
        "/v1/runs",
        json={
            "tenant_id": "acme-prod",
            "task": "Deploy patch",
            "require_deploy": True,
            "hitl_token": hitl_token,
            "run_id": data["run_id"],
        },
    )
    assert resumed.status_code == 200
    assert resumed.json()["status"] == "completed"

    # 5. Audit log verification
    audit = client.get("/v1/audit", headers={"X-Admin-Key": "super-secret-admin-key"})
    assert audit.status_code == 200
    assert audit.json()["chain_valid"] is True
