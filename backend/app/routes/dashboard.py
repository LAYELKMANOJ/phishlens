"""Dashboard analytics and ML benchmark metrics routes."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.database.models import ScanRecord
from backend.app.schemas import (
    DailyTrendPoint,
    DashboardStatsResponse,
    ThreatDistributionItem,
    TopIndicatorItem,
)
from backend.app.services.ml_service import get_model_comparison_metrics
from backend.app.services.serializer import serialize_scan

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])

THREAT_LEVELS = ("Low", "Moderate", "High", "Critical")


@router.get("/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(db: Session = Depends(get_db)):
    records = db.query(ScanRecord).order_by(desc(ScanRecord.created_at), desc(ScanRecord.id)).all()
    total_scans = len(records)
    url_scans = sum(1 for r in records if r.scan_type == "url")
    email_scans = sum(1 for r in records if r.scan_type == "email")
    high_risk_count = sum(1 for r in records if r.threat_level in {"High", "Critical"})
    avg_score = round(sum(r.risk_score for r in records) / total_scans, 1) if total_scans else 0.0

    level_counts = Counter(r.threat_level for r in records)
    threat_distribution = [
        ThreatDistributionItem(level=lvl, count=level_counts.get(lvl, 0))
        for lvl in THREAT_LEVELS
    ]

    # Build 7-day trend buckets ending today (UTC)
    today = datetime.now(timezone.utc).date()
    day_buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "high_risk": 0})
    for r in records:
        dt = r.created_at.date() if r.created_at else today
        key = dt.isoformat()
        day_buckets[key]["total"] += 1
        if r.threat_level in {"High", "Critical"}:
            day_buckets[key]["high_risk"] += 1

    daily_trend: list[DailyTrendPoint] = []
    for offset in range(6, -1, -1):
        day = (today - timedelta(days=offset)).isoformat()
        bucket = day_buckets.get(day, {"total": 0, "high_risk": 0})
        daily_trend.append(
            DailyTrendPoint(date=day, total=bucket["total"], high_risk=bucket["high_risk"])
        )

    indicator_counter: Counter[str] = Counter()
    for r in records:
        try:
            indicators = json.loads(r.indicators_json or "[]")
            for ind in indicators:
                title = ind.get("title")
                if title:
                    indicator_counter[title] += 1
        except ValueError:
            continue

    top_indicators = [
        TopIndicatorItem(title=title, count=count)
        for title, count in indicator_counter.most_common(5)
    ]

    recent_scans = [serialize_scan(r) for r in records[:6]]
    model_metrics = get_model_comparison_metrics()

    return DashboardStatsResponse(
        total_scans=total_scans,
        url_scans=url_scans,
        email_scans=email_scans,
        high_risk_count=high_risk_count,
        average_risk_score=avg_score,
        threat_distribution=threat_distribution,
        daily_trend=daily_trend,
        top_indicators=top_indicators,
        recent_scans=recent_scans,
        model_metrics=model_metrics,
    )
