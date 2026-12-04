"""Serialization helpers converting ORM ScanRecord rows to API dicts."""

from __future__ import annotations

import json
from typing import Any

from backend.app.config import PREDICTOR_DISCLAIMER
from backend.app.database.models import ScanRecord


def serialize_scan(record: ScanRecord) -> dict[str, Any]:
    """Convert a ScanRecord ORM instance into a dictionary matching ScanResponse."""
    return {
        "id": record.id,
        "scan_type": record.scan_type,
        "target_input": record.target_input,
        "sender_email": record.sender_email,
        "email_subject": record.email_subject,
        "risk_score": record.risk_score,
        "ml_probability": record.ml_probability,
        "rule_score": record.rule_score,
        "threat_level": record.threat_level,
        "verdict": record.verdict,
        "summary": record.summary,
        "indicators": json.loads(record.indicators_json or "[]"),
        "features": json.loads(record.features_json or "{}"),
        "recommendations": json.loads(record.recommendations_json or "[]"),
        "embedded_urls": json.loads(record.embedded_urls_json or "[]"),
        "disclaimer": PREDICTOR_DISCLAIMER,
        "created_at": record.created_at,
    }


def persist_scan_result(
    db,
    analysis: dict[str, Any],
    user_id: int | None = None,
) -> ScanRecord:
    """Persist an evaluated URL or Email scan result to the database."""
    record = ScanRecord(
        user_id=user_id,
        scan_type=analysis["scan_type"],
        target_input=analysis["target_input"],
        sender_email=analysis.get("sender_email"),
        email_subject=analysis.get("email_subject"),
        risk_score=analysis["risk_score"],
        ml_probability=analysis["ml_probability"],
        rule_score=analysis["rule_score"],
        threat_level=analysis["threat_level"],
        verdict=analysis["verdict"],
        summary=analysis["summary"],
        indicators_json=json.dumps(analysis.get("indicators", [])),
        features_json=json.dumps(analysis.get("features", {})),
        recommendations_json=json.dumps(analysis.get("recommendations", [])),
        embedded_urls_json=json.dumps(analysis.get("embedded_urls", [])),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record
