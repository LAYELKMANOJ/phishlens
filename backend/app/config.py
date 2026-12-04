"""Application configuration for PhishLens."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_SQLITE_PATH = BASE_DIR / "phishlens.db"

_raw_db_url = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{DEFAULT_SQLITE_PATH.as_posix()}",
)
# Normalize cloud PaaS postgres:// URIs for SQLAlchemy 2.x compatibility
if _raw_db_url.startswith("postgres://"):
    _raw_db_url = _raw_db_url.replace("postgres://", "postgresql://", 1)

DATABASE_URL: str = _raw_db_url
SECRET_KEY: str = os.getenv("SECRET_KEY", "phishlens-dev-secret-change-in-production")
TOKEN_EXPIRE_HOURS: int = int(os.getenv("TOKEN_EXPIRE_HOURS", "24"))
CORS_ORIGINS: list[str] = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000",
    ).split(",")
    if origin.strip()
]
SEED_DEMO_DATA: bool = os.getenv("SEED_DEMO_DATA", "true").lower() in {"1", "true", "yes"}

PREDICTOR_DISCLAIMER = (
    "PhishLens provides probabilistic phishing-risk predictions and heuristic threat indicators. "
    "A high risk score does not guarantee malicious intent, and a low score does not guarantee safety."
)
