"""PhishLens FastAPI application entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.config import CORS_ORIGINS, SEED_DEMO_DATA
from backend.app.database.connection import SessionLocal, init_db
from backend.app.database.models import ScanRecord
from backend.app.routes import auth, dashboard, scans
from backend.app.services.ml_service import get_model_comparison_metrics
from backend.app.services.risk_engine import evaluate_email, evaluate_url
from backend.app.services.serializer import persist_scan_result


def seed_initial_scans() -> None:
    """Populate initial sample scans on first boot so the dashboard has telemetry."""
    db = SessionLocal()
    try:
        if db.query(ScanRecord).count() > 0:
            return

        demo_urls = [
            "https://docs.python.org/3/library/urllib.parse.html",
            "http://paypal-secure-verify-account.xyz/login/confirm?session=89ab12ef",
            "https://github.com/fastapi/fastapi",
            "http://192.168.45.21/apple/unlock-account/verify.php",
        ]
        for u in demo_urls:
            persist_scan_result(db, evaluate_url(u))

        demo_email = evaluate_email(
            sender="security-alert@paypa1-support.xyz",
            subject="URGENT: Your Account Has Been Suspended - Verify Within 24 Hours!",
            body=(
                "Dear Customer,\n\n"
                "We detected unauthorized login activity on your account. "
                "Please verify your password immediately within 24 hours to avoid permanent restriction:\n"
                "http://paypal.verify-security-portal.xyz/login/auth?token=99a8f12c\n\n"
                "Failure to confirm your billing details will result in account lock."
            ),
        )
        persist_scan_result(db, demo_email)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    # Warm up ML artifacts on startup
    get_model_comparison_metrics()
    if SEED_DEMO_DATA:
        seed_initial_scans()
    yield


app = FastAPI(
    title="PhishLens API",
    description="AI-Powered Phishing Detection Platform combining Scikit-learn ML and rule-based heuristics.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=("*" not in CORS_ORIGINS),
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(dashboard.router)


@app.get("/api/health", tags=["System"])
def health_check():
    return {"status": "ok", "service": "phishlens-api", "version": "1.0.0"}
