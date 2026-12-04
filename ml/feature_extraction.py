"""Feature extraction utilities for URL phishing risk prediction."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qs, urlparse

SUSPICIOUS_WORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "banking",
    "wallet",
    "password",
    "credential",
    "recover",
    "unlock",
    "suspend",
    "suspended",
    "alert",
    "billing",
    "invoice",
    "webscr",
    "auth",
    "token",
    "validate",
    "support-team",
    "urgent",
)

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "click",
    "work",
    "zip",
    "mov",
    "loan",
    "buzz",
    "icu",
    "club",
    "cfd",
    "sbs",
    "rest",
    "fit",
    "vip",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
}

BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com", "azure.com"),
    "google": ("google.com", "gmail.com", "accounts.google.com", "drive.google.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "dropbox": ("dropbox.com",),
    "linkedin": ("linkedin.com",),
    "adobe": ("adobe.com",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "github": ("github.com",),
    "stripe": ("stripe.com",),
}

FEATURE_NAMES: list[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "hostname_hyphens",
    "num_underscores",
    "num_slashes",
    "num_digits",
    "digit_ratio",
    "num_special_chars",
    "num_query_params",
    "is_https",
    "has_ip_address",
    "has_at_symbol",
    "has_double_slash_redirect",
    "has_punycode",
    "num_subdomains",
    "suspicious_tld",
    "is_url_shortener",
    "suspicious_word_count",
    "brand_impersonation",
    "shannon_entropy",
]

IPV4_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$"
)
HEX_IP_PATTERN = re.compile(r"^0x[0-9a-fA-F]+$")


def normalize_url(raw_url: str) -> tuple[str, bool]:
    """Normalize a URL for parsing and indicate whether an explicit scheme existed."""
    cleaned = raw_url.strip()
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned))
    if not has_scheme:
        return f"http://{cleaned}", False
    return cleaned, True


def calculate_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        4,
    )


def _get_registrable_domain(hostname: str) -> str:
    parts = [p for p in hostname.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part public suffixes like .co.uk, .com.au, .co.in
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "ac", "gov"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_url_features(raw_url: str) -> dict[str, Any]:
    """Extract numeric security features and contextual metadata from a URL."""
    normalized, has_scheme = normalize_url(raw_url)
    parsed = urlparse(normalized)

    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    lower_url = raw_url.strip().lower()

    is_https = 1 if (has_scheme and scheme == "https") else 0
    has_ip = 1 if (IPV4_PATTERN.match(hostname) or HEX_IP_PATTERN.match(hostname)) else 0

    host_parts = [p for p in hostname.split(".") if p]
    registrable_domain = _get_registrable_domain(hostname) if hostname else ""
    reg_parts_count = len([p for p in registrable_domain.split(".") if p])
    num_subdomains = max(0, len(host_parts) - reg_parts_count) if not has_ip else 0
    tld = host_parts[-1] if host_parts and not has_ip else ""

    # Check if a known brand name appears anywhere in the URL while the registrable domain is NOT official
    brand_impersonation = 0
    matched_brands: list[str] = []
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if brand in lower_url:
            is_official = any(
                registrable_domain == dom or hostname.endswith(f".{dom}")
                for dom in official_domains
            )
            if not is_official:
                brand_impersonation = 1
                matched_brands.append(brand)

    matched_keywords = [kw for kw in SUSPICIOUS_WORDS if kw in lower_url]
    num_digits = sum(ch.isdigit() for ch in raw_url)
    url_len = len(raw_url.strip())

    # Check for '//' appearing after the initial scheme separator
    after_scheme = normalized.split("://", 1)[1] if "://" in normalized else normalized
    has_double_slash_redirect = 1 if "//" in after_scheme else 0

    features: dict[str, Any] = {
        "url_length": url_len,
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": raw_url.count("."),
        "num_hyphens": raw_url.count("-"),
        "hostname_hyphens": hostname.count("-"),
        "num_underscores": raw_url.count("_"),
        "num_slashes": raw_url.count("/"),
        "num_digits": num_digits,
        "digit_ratio": round(num_digits / max(url_len, 1), 4),
        "num_special_chars": sum(raw_url.count(ch) for ch in "?=&%@!~;"),
        "num_query_params": len(parse_qs(query, keep_blank_values=True)),
        "is_https": is_https,
        "has_ip_address": has_ip,
        "has_at_symbol": 1 if "@" in raw_url else 0,
        "has_double_slash_redirect": has_double_slash_redirect,
        "has_punycode": 1 if "xn--" in hostname else 0,
        "num_subdomains": num_subdomains,
        "suspicious_tld": 1 if tld in SUSPICIOUS_TLDS else 0,
        "is_url_shortener": 1 if registrable_domain in URL_SHORTENERS or hostname in URL_SHORTENERS else 0,
        "suspicious_word_count": len(matched_keywords),
        "brand_impersonation": brand_impersonation,
        "shannon_entropy": calculate_shannon_entropy(raw_url.strip()),
        # Auxiliary metadata (not passed as model columns directly)
        "_meta": {
            "normalized_url": normalized,
            "scheme": scheme if has_scheme else "none",
            "hostname": hostname,
            "registrable_domain": registrable_domain,
            "tld": tld,
            "matched_keywords": matched_keywords,
            "matched_brands": matched_brands,
        },
    }
    return features


def features_to_vector(features: dict[str, Any]) -> list[float]:
    """Convert extracted feature dict into an ordered numeric list matching FEATURE_NAMES."""
    return [float(features[name]) for name in FEATURE_NAMES]
