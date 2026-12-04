"""Pydantic schemas for PhishLens REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class ThreatIndicator(BaseModel):
    code: str
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    category: str
    description: str
    evidence: str | None = None
    weight: int = 0


class EmbeddedUrlResult(BaseModel):
    url: str
    risk_score: int
    threat_level: str
    ml_probability: float
    top_reason: str


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="URL to analyze for phishing risk")


class EmailScanRequest(BaseModel):
    sender: str | None = Field(default=None, max_length=255, description="Optional sender email address")
    subject: str = Field(..., min_length=1, max_length=500, description="Email subject line")
    body: str = Field(..., min_length=5, max_length=25000, description="Email body content")


class ScanResponse(BaseModel):
    id: int
    scan_type: Literal["url", "email"]
    target_input: str
    sender_email: str | None = None
    email_subject: str | None = None
    risk_score: int
    ml_probability: float
    rule_score: int
    threat_level: Literal["Low", "Moderate", "High", "Critical"]
    verdict: str
    summary: str
    indicators: list[ThreatIndicator]
    features: dict[str, Any]
    recommendations: list[str]
    embedded_urls: list[EmbeddedUrlResult] = []
    disclaimer: str
    created_at: datetime


class ScanListResponse(BaseModel):
    items: list[ScanResponse]
    total: int


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)
    full_name: str | None = Field(default=None, max_length=120)


class LoginRequest(BaseModel):
    username_or_email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str | None = None
    role: str
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class DailyTrendPoint(BaseModel):
    date: str
    total: int
    high_risk: int


class ThreatDistributionItem(BaseModel):
    level: str
    count: int


class TopIndicatorItem(BaseModel):
    title: str
    count: int


class DashboardStatsResponse(BaseModel):
    total_scans: int
    url_scans: int
    email_scans: int
    high_risk_count: int
    average_risk_score: float
    threat_distribution: list[ThreatDistributionItem]
    daily_trend: list[DailyTrendPoint]
    top_indicators: list[TopIndicatorItem]
    recent_scans: list[ScanResponse]
    model_metrics: dict[str, Any]
