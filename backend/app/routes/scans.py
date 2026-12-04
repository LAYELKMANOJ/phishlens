"""URL and Email scanning, scan history, and PDF report routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db
from backend.app.database.models import ScanRecord, User
from backend.app.schemas import (
    EmailScanRequest,
    ScanListResponse,
    ScanResponse,
    UrlScanRequest,
)
from backend.app.services.auth_service import get_optional_user
from backend.app.services.pdf_service import generate_scan_pdf
from backend.app.services.risk_engine import evaluate_email, evaluate_url
from backend.app.services.serializer import persist_scan_result, serialize_scan

router = APIRouter(prefix="/api", tags=["Scanning & History"])


@router.post("/scan/url", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def scan_url(
    payload: UrlScanRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    cleaned_url = payload.url.strip()
    if not cleaned_url or " " in cleaned_url:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Please provide a valid URL without spaces.",
        )
    analysis = evaluate_url(cleaned_url)
    record = persist_scan_result(db, analysis, user_id=current_user.id if current_user else None)
    return serialize_scan(record)


@router.post("/scan/email", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def scan_email(
    payload: EmailScanRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
):
    analysis = evaluate_email(
        sender=payload.sender,
        subject=payload.subject,
        body=payload.body,
    )
    record = persist_scan_result(db, analysis, user_id=current_user.id if current_user else None)
    return serialize_scan(record)


@router.get("/scans", response_model=ScanListResponse)
def list_scans(
    scan_type: str | None = Query(default=None, pattern="^(url|email)$"),
    threat_level: str | None = Query(default=None, pattern="^(Low|Moderate|High|Critical)$"),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=30, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(ScanRecord)
    if scan_type:
        query = query.filter(ScanRecord.scan_type == scan_type)
    if threat_level:
        query = query.filter(ScanRecord.threat_level == threat_level)
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            ScanRecord.target_input.ilike(term) | ScanRecord.summary.ilike(term)
        )

    total = query.count()
    rows = query.order_by(desc(ScanRecord.created_at), desc(ScanRecord.id)).offset(offset).limit(limit).all()
    return ScanListResponse(items=[serialize_scan(r) for r in rows], total=total)


@router.get("/scans/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return serialize_scan(record)


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    db.delete(record)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/scans/{scan_id}/report")
def download_scan_report(scan_id: int, db: Session = Depends(get_db)):
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    scan_data = serialize_scan(record)
    scan_data["created_at"] = record.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    pdf_bytes = generate_scan_pdf(scan_data)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="phishlens-report-{scan_id}.pdf"'
        },
    )
