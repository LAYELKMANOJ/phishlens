"""Risk analysis engine combining ML phishing probability and security rules."""

from __future__ import annotations

from typing import Any

from backend.app.config import PREDICTOR_DISCLAIMER
from backend.app.services.ml_service import get_public_features, predict_url_probability
from backend.app.services.rule_engine import (
    analyze_email_rules,
    analyze_url_rules,
    extract_urls_from_text,
)
from ml.feature_extraction import extract_url_features


def _classify_score(score: int) -> tuple[str, str]:
    if score >= 75:
        return "Critical", "High Phishing Risk"
    if score >= 50:
        return "High", "High Phishing Risk"
    if score >= 25:
        return "Moderate", "Suspicious"
    return "Low", "Likely Legitimate"


def _build_recommendations(threat_level: str, scan_type: str, indicators: list[dict[str, Any]]) -> list[str]:
    codes = {ind["code"] for ind in indicators}
    recs: list[str] = []

    if threat_level in {"High", "Critical"}:
        recs.append("Do not click the link, submit credentials, or download attachments from this source.")
        recs.append("Navigate manually to the official website via a trusted bookmark or search engine instead.")
    elif threat_level == "Moderate":
        recs.append("Treat this item with caution and independently verify its authenticity before interacting.")
    else:
        recs.append("No strong phishing indicators were triggered, though you should always verify domain spelling before entering credentials.")

    if "URL_NO_HTTPS" in codes:
        recs.append("Avoid entering passwords or payment information on non-HTTPS pages.")
    if "URL_SHORTENER" in codes:
        recs.append("Expand shortened URLs in a safe preview tool before visiting the destination.")
    if "URL_BRAND_SPOOF" in codes or "EMAIL_SENDER_LINK_MISMATCH" in codes:
        recs.append("Contact the organization directly through its official support channel to confirm any security alert.")
    if scan_type == "email" and ("EMAIL_CREDENTIAL_HARVEST" in codes or "EMAIL_URGENCY_LURE" in codes):
        recs.append("Report suspicious emails to your organization's IT security team or email provider.")

    return recs


def evaluate_url(raw_url: str) -> dict[str, Any]:
    """Run full ML + rule-based phishing risk analysis on a URL."""
    features = extract_url_features(raw_url)
    ml_prob, model_name = predict_url_probability(features)
    rule_score, indicators = analyze_url_rules(raw_url, features)

    # Combine ML probability (60%) and rule heuristics (40%), while allowing critical rules to elevate risk
    ml_component = ml_prob * 100.0
    combined = round(0.60 * ml_component + 0.40 * rule_score)
    if rule_score >= 60 and combined < 65:
        combined = round(0.5 * ml_component + 0.5 * rule_score)
    risk_score = max(0, min(100, int(combined)))

    threat_level, verdict = _classify_score(risk_score)
    public_features = get_public_features(features)
    public_features["ml_model_used"] = model_name

    if indicators:
        top_titles = ", ".join(ind["title"] for ind in indicators[:3])
        summary = (
            f"PhishLens assigned a risk score of {risk_score}/100 ({threat_level}). "
            f"The {model_name} predictor estimated {round(ml_prob * 100, 1)}% phishing probability, "
            f"and rule analysis flagged: {top_titles}."
        )
    else:
        summary = (
            f"PhishLens assigned a low risk score of {risk_score}/100 ({threat_level}). "
            f"The {model_name} predictor estimated {round(ml_prob * 100, 1)}% phishing probability "
            f"with no major structural or lexical red flags detected."
        )

    return {
        "scan_type": "url",
        "target_input": raw_url.strip(),
        "sender_email": None,
        "email_subject": None,
        "risk_score": risk_score,
        "ml_probability": ml_prob,
        "rule_score": rule_score,
        "threat_level": threat_level,
        "verdict": verdict,
        "summary": summary,
        "indicators": indicators,
        "features": public_features,
        "recommendations": _build_recommendations(threat_level, "url", indicators),
        "embedded_urls": [],
        "disclaimer": PREDICTOR_DISCLAIMER,
    }


def evaluate_email(sender: str | None, subject: str, body: str) -> dict[str, Any]:
    """Analyze an email's social engineering cues and all embedded URLs."""
    urls = extract_urls_from_text(f"{subject}\n{body}")
    embedded_results: list[dict[str, Any]] = []
    max_ml_prob = 0.0
    max_url_risk = 0

    for u in urls:
        res = evaluate_url(u)
        max_ml_prob = max(max_ml_prob, res["ml_probability"])
        max_url_risk = max(max_url_risk, res["risk_score"])
        top_reason = res["indicators"][0]["title"] if res["indicators"] else "No major URL flags"
        embedded_results.append(
            {
                "url": u,
                "risk_score": res["risk_score"],
                "threat_level": res["threat_level"],
                "ml_probability": res["ml_probability"],
                "top_reason": top_reason,
            }
        )

    rule_score, indicators, email_features = analyze_email_rules(
        sender=sender,
        subject=subject,
        body=body,
        embedded_url_results=embedded_results,
    )

    if embedded_results:
        risk_score = max(0, min(100, round(0.55 * rule_score + 0.45 * max_url_risk)))
        effective_ml_prob = round(max_ml_prob, 4)
    else:
        # Without URLs, rely on email NLP/rule heuristics plus mild baseline calibration
        risk_score = max(0, min(100, rule_score))
        effective_ml_prob = round(min(0.95, rule_score / 100.0), 4)

    threat_level, verdict = _classify_score(risk_score)

    if indicators:
        top_titles = ", ".join(ind["title"] for ind in indicators[:3])
        summary = (
            f"Email analysis produced a risk score of {risk_score}/100 ({threat_level}) "
            f"across {len(embedded_results)} extracted link(s). Key findings: {top_titles}."
        )
    else:
        summary = (
            f"Email analysis produced a low risk score of {risk_score}/100 ({threat_level}) "
            f"with no strong social-engineering or malicious link indicators detected."
        )

    return {
        "scan_type": "email",
        "target_input": subject.strip(),
        "sender_email": sender.strip() if sender else None,
        "email_subject": subject.strip(),
        "risk_score": risk_score,
        "ml_probability": effective_ml_prob,
        "rule_score": rule_score,
        "threat_level": threat_level,
        "verdict": verdict,
        "summary": summary,
        "indicators": indicators,
        "features": email_features,
        "recommendations": _build_recommendations(threat_level, "email", indicators),
        "embedded_urls": embedded_results,
        "disclaimer": PREDICTOR_DISCLAIMER,
    }
