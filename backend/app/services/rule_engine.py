"""Rule-based security heuristics for URLs and email content."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

URL_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\)\]]+",
    re.IGNORECASE,
)

EMAIL_URGENCY_PATTERNS: list[tuple[str, str]] = [
    (r"\burgent\b|\bimmediately\b|\baction required\b", "Urgency / pressure phrase"),
    (r"\bwithin\s+\d+\s*(?:hours?|hrs?|minutes?)\b", "Artificial countdown deadline"),
    (r"\bsuspend(?:ed)?\b|\bterminated\b|\blocked\b|\brestricted\b", "Account suspension threat"),
    (r"\bunauthorized\b|\bunusual\s+(?:login|activity|sign-?in)\b", "Security alert fear lure"),
    (r"\bfinal\s+(?:notice|warning|reminder)\b", "Escalated final-notice pressure"),
]

EMAIL_CREDENTIAL_PATTERNS: list[tuple[str, str]] = [
    (r"\bverify\s+your\s+(?:account|identity|email|password|details)\b", "Credential verification prompt"),
    (r"\bconfirm\s+(?:your\s+)?(?:password|pin|bank|card|billing)\b", "Sensitive financial/credential request"),
    (r"\breset\s+your\s+password\b|\bupdate\s+payment\b", "Account takeover / billing update lure"),
    (r"\b(?:ssn|social\s+security|credit\s+card|cvv|wire\s+transfer|gift\s+card|seed\s+phrase)\b", "High-risk financial or identity keyword"),
]

GENERIC_GREETINGS = (
    "dear customer",
    "dear user",
    "dear client",
    "dear account holder",
    "valued customer",
    "dear member",
)

FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "hotmail.com",
    "outlook.com",
    "aol.com",
    "protonmail.com",
    "mail.com",
    "yandex.com",
}

CORP_SPOOF_KEYWORDS = ("bank", "paypal", "apple", "microsoft", "amazon", "support", "security", "billing", "hr", "it-desk")

SUSPICIOUS_ATTACHMENT_TERMS = (".exe", ".scr", ".js", ".vbs", ".zip", ".iso", ".html", "enable macros", "macro")


def _indicator(
    code: str,
    title: str,
    severity: str,
    category: str,
    description: str,
    evidence: str | None = None,
    weight: int = 10,
) -> dict[str, Any]:
    return {
        "code": code,
        "title": title,
        "severity": severity,
        "category": category,
        "description": description,
        "evidence": evidence,
        "weight": weight,
    }


def analyze_url_rules(raw_url: str, features: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
    """Evaluate deterministic security rules on a URL and return (rule_score, indicators)."""
    meta = features.get("_meta", {})
    indicators: list[dict[str, Any]] = []

    if features.get("has_ip_address"):
        indicators.append(
            _indicator(
                "URL_IP_HOST",
                "Raw IP Address Used as Host",
                "critical",
                "Infrastructure",
                "Legitimate organizations rarely ask users to sign in via a bare IP address instead of a verified domain.",
                evidence=meta.get("hostname"),
                weight=32,
            )
        )

    if features.get("brand_impersonation"):
        brands = ", ".join(meta.get("matched_brands", []))
        indicators.append(
            _indicator(
                "URL_BRAND_SPOOF",
                "Potential Brand Impersonation",
                "critical",
                "Deception",
                "A well-known brand name appears in the URL while the registered domain does not belong to that brand.",
                evidence=f"Brands: {brands} | Domain: {meta.get('registrable_domain')}",
                weight=34,
            )
        )

    if features.get("has_at_symbol"):
        indicators.append(
            _indicator(
                "URL_AT_OBFUSCATION",
                "'@' Symbol Credential/Redirect Trick",
                "high",
                "Obfuscation",
                "Browsers ignore text before '@' in URL authority sections, allowing attackers to disguise the real destination.",
                evidence=raw_url[:100],
                weight=25,
            )
        )

    if features.get("has_punycode"):
        indicators.append(
            _indicator(
                "URL_PUNYCODE",
                "Punycode / Internationalized Domain (xn--)",
                "high",
                "Homoglyph",
                "Punycode domains can be used in IDN homograph attacks to visually mimic trusted domain names.",
                evidence=meta.get("hostname"),
                weight=22,
            )
        )

    if not features.get("is_https"):
        indicators.append(
            _indicator(
                "URL_NO_HTTPS",
                "Missing HTTPS Encryption",
                "medium",
                "Transport Security",
                "The URL uses unencrypted HTTP or omits HTTPS, exposing submitted credentials or data in transit.",
                evidence=f"Scheme: {meta.get('scheme', 'none')}",
                weight=14,
            )
        )

    if features.get("suspicious_tld"):
        indicators.append(
            _indicator(
                "URL_SUSPICIOUS_TLD",
                "High-Abuse Top-Level Domain",
                "medium",
                "Domain Reputation",
                "This top-level domain is frequently abused in low-cost, disposable phishing campaigns.",
                evidence=f".{meta.get('tld', '')}",
                weight=16,
            )
        )

    if features.get("is_url_shortener"):
        indicators.append(
            _indicator(
                "URL_SHORTENER",
                "Shortened / Masked Destination URL",
                "medium",
                "Obfuscation",
                "URL shorteners hide the final landing page, making it difficult to verify destination legitimacy before clicking.",
                evidence=meta.get("hostname"),
                weight=16,
            )
        )

    if features.get("num_subdomains", 0) >= 3:
        indicators.append(
            _indicator(
                "URL_DEEP_SUBDOMAINS",
                "Excessive Subdomain Nesting",
                "high",
                "Structure",
                "Deeply nested subdomains are commonly used to push a spoofed brand name to the left side of the address bar.",
                evidence=f"{features['num_subdomains']} subdomains ({meta.get('hostname')})",
                weight=18,
            )
        )

    if features.get("hostname_hyphens", 0) >= 2:
        indicators.append(
            _indicator(
                "URL_HYPHENATED_HOST",
                "Multiple Hyphens in Hostname",
                "medium",
                "Structure",
                "Lookalike phishing domains frequently chain multiple words with hyphens to mimic official portals.",
                evidence=f"{features['hostname_hyphens']} hyphens in {meta.get('hostname')}",
                weight=12,
            )
        )

    if features.get("has_double_slash_redirect"):
        indicators.append(
            _indicator(
                "URL_DOUBLE_SLASH",
                "Double-Slash Path Redirect Pattern",
                "medium",
                "Obfuscation",
                "An unexpected '//' inside the URL path can indicate open-redirect chaining or URL masking.",
                evidence=raw_url[:100],
                weight=12,
            )
        )

    kw_count = features.get("suspicious_word_count", 0)
    if kw_count >= 2:
        kws = ", ".join(meta.get("matched_keywords", [])[:5])
        indicators.append(
            _indicator(
                "URL_SUSPICIOUS_KEYWORDS",
                "Multiple Credential-Lure Keywords",
                "high" if kw_count >= 3 else "medium",
                "Lexical",
                "URL contains multiple high-risk action words commonly associated with credential-harvesting pages.",
                evidence=kws,
                weight=18 if kw_count >= 3 else 12,
            )
        )

    if features.get("url_length", 0) >= 95:
        indicators.append(
            _indicator(
                "URL_EXCESSIVE_LENGTH",
                "Unusually Long URL",
                "low",
                "Structure",
                "Very long URLs are often used to hide suspicious parameters or push the real domain out of view.",
                evidence=f"{features['url_length']} characters",
                weight=8,
            )
        )

    if features.get("shannon_entropy", 0.0) >= 4.45:
        indicators.append(
            _indicator(
                "URL_HIGH_ENTROPY",
                "High Lexical Randomness (Entropy)",
                "low",
                "Obfuscation",
                "Elevated character entropy can reflect randomized tracking tokens or dynamically generated phishing paths.",
                evidence=f"Entropy: {features['shannon_entropy']} bits/char",
                weight=8,
            )
        )

    raw_score = sum(item["weight"] for item in indicators)
    rule_score = min(100, raw_score)
    return rule_score, indicators


def extract_urls_from_text(text: str) -> list[str]:
    """Extract unique candidate URLs from email text."""
    matches = URL_REGEX.findall(text or "")
    cleaned: list[str] = []
    seen: set[str] = set()
    for m in matches:
        url = m.rstrip(".,;:!?\"')")
        if url and url not in seen:
            seen.add(url)
            cleaned.append(url)
    return cleaned[:10]


def analyze_email_rules(
    sender: str | None,
    subject: str,
    body: str,
    embedded_url_results: list[dict[str, Any]],
) -> tuple[int, list[dict[str, Any]], dict[str, Any]]:
    """Evaluate email content for social engineering and phishing indicators."""
    combined = f"{subject}\n{body}"
    lower_combined = combined.lower()
    indicators: list[dict[str, Any]] = []

    urgency_hits: list[str] = []
    for pattern, label in EMAIL_URGENCY_PATTERNS:
        m = re.search(pattern, lower_combined)
        if m:
            urgency_hits.append(f"{label} ('{m.group(0)}')")

    if urgency_hits:
        indicators.append(
            _indicator(
                "EMAIL_URGENCY_LURE",
                "Urgency or Fear-Based Pressure",
                "high" if len(urgency_hits) >= 2 else "medium",
                "Social Engineering",
                "Phishing emails frequently manufacture urgency or fear of account suspension to rush victims into clicking.",
                evidence="; ".join(urgency_hits[:3]),
                weight=22 if len(urgency_hits) >= 2 else 14,
            )
        )

    cred_hits: list[str] = []
    for pattern, label in EMAIL_CREDENTIAL_PATTERNS:
        m = re.search(pattern, lower_combined)
        if m:
            cred_hits.append(f"{label} ('{m.group(0)}')")

    if cred_hits:
        indicators.append(
            _indicator(
                "EMAIL_CREDENTIAL_HARVEST",
                "Credential or Sensitive Info Solicitation",
                "critical" if len(cred_hits) >= 2 else "high",
                "Intent",
                "The message asks the recipient to verify passwords, financial details, or sensitive account credentials.",
                evidence="; ".join(cred_hits[:3]),
                weight=28 if len(cred_hits) >= 2 else 20,
            )
        )

    greeting_hits = [g for g in GENERIC_GREETINGS if g in lower_combined]
    if greeting_hits:
        indicators.append(
            _indicator(
                "EMAIL_GENERIC_GREETING",
                "Generic / Impersonal Salutation",
                "low",
                "Content",
                "Mass phishing campaigns often use generic greetings instead of your verified account name.",
                evidence=greeting_hits[0].title(),
                weight=8,
            )
        )

    # Sender analysis
    sender_clean = (sender or "").strip().lower()
    sender_domain = ""
    if "@" in sender_clean:
        # Handle Display Name <addr@domain>
        addr_match = re.search(r"[\w.+-]+@([\w.-]+)", sender_clean)
        if addr_match:
            sender_domain = addr_match.group(1)

        if sender_domain in FREE_WEBMAIL_DOMAINS and any(kw in lower_combined for kw in CORP_SPOOF_KEYWORDS):
            indicators.append(
                _indicator(
                    "EMAIL_FREE_WEBMAIL_SPOOF",
                    "Corporate/Bank Claim from Free Webmail",
                    "high",
                    "Sender Identity",
                    "The message references institutional security or billing while originating from a public webmail domain.",
                    evidence=sender_clean,
                    weight=22,
                )
            )

        if any(tld in sender_domain.split(".")[-1:] for tld in ("xyz", "top", "tk", "ml", "cf", "gq", "icu")):
            indicators.append(
                _indicator(
                    "EMAIL_SUSPICIOUS_SENDER_TLD",
                    "Sender Uses High-Abuse TLD",
                    "medium",
                    "Sender Identity",
                    "Sender domain uses a top-level domain often associated with disposable phishing infrastructure.",
                    evidence=sender_domain,
                    weight=16,
                )
            )

    # Check if embedded URLs target a different domain than the sender
    if sender_domain and embedded_url_results:
        mismatched = []
        for item in embedded_url_results:
            host = (urlparse(item["url"] if "://" in item["url"] else f"http://{item['url']}").hostname or "").lower()
            if host and sender_domain not in host and host not in sender_domain:
                mismatched.append(host)
        if mismatched:
            indicators.append(
                _indicator(
                    "EMAIL_SENDER_LINK_MISMATCH",
                    "Sender Domain Differs from Embedded Links",
                    "high",
                    "Link Integrity",
                    "Links inside the email point to a different domain than the claimed sender address.",
                    evidence=f"Sender: {sender_domain} -> Link: {mismatched[0]}",
                    weight=18,
                )
            )

    # Suspicious attachment / macro lures
    attach_hits = [term for term in SUSPICIOUS_ATTACHMENT_TERMS if term in lower_combined]
    if attach_hits:
        indicators.append(
            _indicator(
                "EMAIL_ATTACHMENT_LURE",
                "Risky Attachment or Macro Reference",
                "high",
                "Payload",
                "Message references executable/archive file types or macro activation commonly used to deliver malware.",
                evidence=", ".join(attach_hits[:3]),
                weight=20,
            )
        )

    # Excessive exclamation marks or ALL CAPS urgency in subject
    alpha_chars = [c for c in subject if c.isalpha()]
    upper_ratio = (sum(1 for c in alpha_chars if c.isupper()) / len(alpha_chars)) if alpha_chars else 0.0
    if subject.count("!") >= 2 or (len(alpha_chars) >= 8 and upper_ratio >= 0.65):
        indicators.append(
            _indicator(
                "EMAIL_ALARMIST_FORMATTING",
                "Alarmist Subject Formatting",
                "low",
                "Social Engineering",
                "Heavy use of uppercase text or exclamation marks is a common psychological trigger in phishing subjects.",
                evidence=subject[:80],
                weight=8,
            )
        )

    # Incorporate highest-risk embedded URL findings
    max_url_risk = 0
    if embedded_url_results:
        max_url_risk = max(item["risk_score"] for item in embedded_url_results)
        if max_url_risk >= 50:
            worst = max(embedded_url_results, key=lambda x: x["risk_score"])
            indicators.append(
                _indicator(
                    "EMAIL_MALICIOUS_LINK",
                    "High-Risk Embedded URL Detected",
                    "critical" if max_url_risk >= 75 else "high",
                    "Embedded Link",
                    f"Embedded link scored {worst['risk_score']}/100 ({worst['threat_level']}) in PhishLens URL analysis.",
                    evidence=worst["url"][:100],
                    weight=30 if max_url_risk >= 75 else 22,
                )
            )

    raw_rule_score = sum(ind["weight"] for ind in indicators)
    rule_score = min(100, raw_rule_score)

    email_features = {
        "subject_length": len(subject),
        "body_length": len(body),
        "word_count": len(combined.split()),
        "embedded_url_count": len(embedded_url_results),
        "max_embedded_url_risk": max_url_risk,
        "urgency_signal_count": len(urgency_hits),
        "credential_signal_count": len(cred_hits),
        "sender_domain": sender_domain or "not_provided",
    }

    return rule_score, indicators, email_features
