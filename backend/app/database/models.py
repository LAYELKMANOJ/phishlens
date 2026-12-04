"""SQLAlchemy ORM models for users and phishing scan records."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from backend.app.database.connection import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=True)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(30), default="analyst", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    scans = relationship("ScanRecord", back_populates="user")


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    scan_type = Column(String(16), nullable=False, index=True)  # "url" or "email"
    target_input = Column(Text, nullable=False)
    sender_email = Column(String(255), nullable=True)
    email_subject = Column(String(500), nullable=True)
    risk_score = Column(Integer, nullable=False, index=True)
    ml_probability = Column(Float, nullable=False)
    rule_score = Column(Integer, nullable=False)
    threat_level = Column(String(24), nullable=False, index=True)
    verdict = Column(String(64), nullable=False)
    summary = Column(Text, nullable=False)
    indicators_json = Column(Text, nullable=False, default="[]")
    features_json = Column(Text, nullable=False, default="{}")
    recommendations_json = Column(Text, nullable=False, default="[]")
    embedded_urls_json = Column(Text, nullable=False, default="[]")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="scans")
