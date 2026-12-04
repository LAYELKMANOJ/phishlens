"""Automated pytest suite for PhishLens ML features, API routes, and PDF generation."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

os.environ["SEED_DEMO_DATA"] = "false"

from backend.app.database.connection import Base, get_db  # noqa: E402
from backend.app.main import app  # noqa: E402
from ml.feature_extraction import extract_url_features  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    test_db_path = tmp_path / "test_phishlens.db"
    engine = create_engine(
        f"sqlite:///{test_db_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_feature_extraction_detects_suspicious_signals():
    features = extract_url_features("http://paypal-verify-login.xyz/auth?token=abc123")
    assert features["is_https"] == 0
    assert features["suspicious_tld"] == 1
    assert features["brand_impersonation"] == 1
    assert features["suspicious_word_count"] >= 3


def test_health_endpoint(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_url_scan_lifecycle_and_pdf_report(client: TestClient):
    phishing_res = client.post(
        "/api/scan/url",
        json={"url": "http://paypal-secure-verify-account.xyz/login/confirm?session=89ab12ef"},
    )
    assert phishing_res.status_code == 201
    phish_data = phishing_res.json()
    assert phish_data["risk_score"] >= 50
    assert phish_data["threat_level"] in {"High", "Critical"}
    assert len(phish_data["indicators"]) >= 2

    safe_res = client.post(
        "/api/scan/url",
        json={"url": "https://github.com/fastapi/fastapi"},
    )
    assert safe_res.status_code == 201
    safe_data = safe_res.json()
    assert safe_data["risk_score"] < 40

    # Verify history list
    list_res = client.get("/api/scans")
    assert list_res.status_code == 200
    assert list_res.json()["total"] == 2

    # Verify PDF report generation
    pdf_res = client.get(f"/api/scans/{phish_data['id']}/report")
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF")

    # Verify delete
    del_res = client.delete(f"/api/scans/{safe_data['id']}")
    assert del_res.status_code == 204


def test_email_scan_with_embedded_url(client: TestClient):
    res = client.post(
        "/api/scan/email",
        json={
            "sender": "alert@paypa1-support.xyz",
            "subject": "URGENT: Verify your account within 24 hours!",
            "body": (
                "Dear Customer, verify your password immediately at "
                "http://192.168.12.34/paypal/login.php to avoid suspension."
            ),
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["scan_type"] == "email"
    assert data["risk_score"] >= 55
    assert len(data["embedded_urls"]) == 1
    assert data["embedded_urls"][0]["risk_score"] >= 50


def test_dashboard_stats_and_auth(client: TestClient):
    reg_res = client.post(
        "/api/auth/register",
        json={
            "username": "analyst_demo",
            "email": "analyst@example.com",
            "password": "securepassword123",
            "full_name": "Demo Analyst",
        },
    )
    assert reg_res.status_code == 201
    token = reg_res.json()["access_token"]

    me_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "analyst_demo"

    stats_res = client.get("/api/dashboard/stats")
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert "model_metrics" in stats
    assert len(stats["model_metrics"]["models"]) == 2
