"""Generate a curated, realistic URL dataset for training and evaluating PhishLens."""

from __future__ import annotations

import csv
import random
from pathlib import Path

DATASET_PATH = Path(__file__).resolve().parent / "phishing_urls.csv"

LEGITIMATE_DOMAINS = [
    "github.com",
    "stackoverflow.com",
    "wikipedia.org",
    "python.org",
    "docs.python.org",
    "developer.mozilla.org",
    "fastapi.tiangolo.com",
    "react.dev",
    "tailwindcss.com",
    "scikit-learn.org",
    "postgresql.org",
    "docker.com",
    "microsoft.com",
    "learn.microsoft.com",
    "accounts.google.com",
    "drive.google.com",
    "mail.google.com",
    "paypal.com",
    "amazon.com",
    "aws.amazon.com",
    "apple.com",
    "icloud.com",
    "netflix.com",
    "linkedin.com",
    "dropbox.com",
    "stripe.com",
    "dashboard.stripe.com",
    "nytimes.com",
    "bbc.co.uk",
    "reuters.com",
    "mit.edu",
    "stanford.edu",
    "ieee.org",
    "arxiv.org",
    "cloudflare.com",
    "npmjs.com",
    "pypi.org",
    "ubuntu.com",
    "debian.org",
    "chase.com",
    "bankofamerica.com",
    "dhl.com",
    "fedex.com",
    "my-university-portal.edu",
    "open-source-security.org",
    "cloud-native-docs.io",
    "student-account-help.edu",
    "dev-login-guide.net",
]

LEGITIMATE_PATHS = [
    "",
    "/",
    "/docs",
    "/about",
    "/pricing",
    "/blog/2025/security-best-practices",
    "/en-us/documentation/overview",
    "/users/profile",
    "/search?q=machine+learning&page=2",
    "/api/v2/reference",
    "/products/cloud-security",
    "/courses/cybersecurity-101",
    "/articles/understanding-tls-certificates",
    "/support/help-center",
    "/downloads/latest-release",
    "/login",
    "/signin",
    "/account/settings",
    "/repos/phishlens/issues/42",
    "/watch?v=dQw4w9WgXcQ&list=PL12345",
    "/news/technology/ai-safety-report-2025",
    "/careers/software-engineer",
    "/terms-of-service",
    "/privacy-policy",
]

BRANDS = [
    "paypal",
    "apple",
    "microsoft",
    "google",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "chase",
    "bankofamerica",
    "wellsfargo",
    "dhl",
    "fedex",
    "dropbox",
    "linkedin",
    "coinbase",
    "binance",
    "stripe",
]

PHISH_WORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "confirm",
    "billing",
    "wallet",
    "auth",
    "suspend",
    "unlock",
    "recover",
    "signin",
    "validate",
]

ABUSED_TLDS = ["xyz", "top", "tk", "ml", "cf", "gq", "click", "buzz", "icu", "club", "work", "info"]
NORMAL_TLDS = ["com", "net", "org", "co", "io"]
SHORTENERS = ["bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "is.gd", "t.co"]


def build_dataset(seed: int = 42, target_per_class: int = 900) -> Path:
    rng = random.Random(seed)
    rows: list[tuple[str, int, str]] = []
    seen: set[str] = set()

    def add_row(url: str, label: int, category: str) -> None:
        if url not in seen:
            seen.add(url)
            rows.append((url, label, category))

    # 1. Legitimate URLs (diverse lengths, paths, query strings, and official login pages)
    legit_count = 0
    while legit_count < target_per_class:
        domain = rng.choice(LEGITIMATE_DOMAINS)
        path = rng.choice(LEGITIMATE_PATHS)
        scheme = "https" if rng.random() < 0.94 else "http"
        if rng.random() < 0.2:
            # Long legitimate query string (teaches model not to rely solely on length)
            token = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=rng.randint(10, 24)))
            url = f"{scheme}://{domain}{path}?utm_source=newsletter&session={token}&ref=homepage"
        elif rng.random() < 0.22:
            sub = rng.choice(["www", "auth", "secure", "portal", "login"])
            url = f"{scheme}://{sub}.{domain}{path}"
        else:
            url = f"{scheme}://{domain}{path}"
        if url not in seen:
            add_row(url, 0, "legitimate")
            legit_count += 1

    # 2. Phishing URLs across realistic attack patterns
    phish_count = 0
    while phish_count < target_per_class:
        pattern = rng.choice(
            [
                "brand_subdomain",
                "brand_hyphen_domain",
                "ip_address",
                "at_symbol_trick",
                "shortener_lure",
                "punycode_spoof",
                "deep_subdomain_redirect",
                "generic_credential_harvest",
            ]
        )
        brand = rng.choice(BRANDS)
        w1, w2 = rng.sample(PHISH_WORDS, 2)
        tld = rng.choice(ABUSED_TLDS) if rng.random() < 0.72 else rng.choice(NORMAL_TLDS)
        scheme = "http" if rng.random() < 0.62 else "https"
        rand_num = rng.randint(10, 9999)
        rand_hex = "".join(rng.choices("0123456789abcdef", k=rng.randint(8, 18)))

        if pattern == "brand_subdomain":
            url = f"{scheme}://{brand}.{w1}-{w2}-portal.{tld}/{w1}/session?id={rand_hex}"
        elif pattern == "brand_hyphen_domain":
            url = f"{scheme}://{brand}-{w1}-{w2}{rand_num}.{tld}/auth/{w2}.php?token={rand_hex}"
        elif pattern == "ip_address":
            ip = f"{rng.randint(45, 210)}.{rng.randint(10, 250)}.{rng.randint(1, 254)}.{rng.randint(2, 250)}"
            url = f"http://{ip}/{brand}/{w1}/index.html?client={rand_hex}"
        elif pattern == "at_symbol_trick":
            url = f"{scheme}://www.{brand}.com@{w1}-{rand_num}.{tld}/{w2}/verify"
        elif pattern == "shortener_lure":
            shortener = rng.choice(SHORTENERS)
            code = "".join(rng.choices("aAbBcCdDeEfFgGhHjJkKmMnNpP23456789", k=7))
            url = f"http://{shortener}/{code}?redirect={brand}-{w1}"
        elif pattern == "punycode_spoof":
            url = f"{scheme}://xn--{brand}-{w1}8a.{tld}/{w2}/account"
        elif pattern == "deep_subdomain_redirect":
            url = f"{scheme}://{w1}.{w2}.security.{brand}-check.{tld}//redirect/{brand}/{w1}?next={rand_hex}"
        else:
            # Subtler HTTPS phishing URL on standard .com/.net TLD without brand keyword
            url = f"{scheme}://portal-{w1}-{w2}-{rand_num}.{tld}/webscr/{w1}?cmd=_login&id={rand_hex}"
            if rng.random() < 0.35:
                url = f"https://{w1}-{w2}-service.com/user/{w2}"

        if url not in seen:
            add_row(url, 1, pattern)
            phish_count += 1

    rng.shuffle(rows)
    DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
    with DATASET_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label", "pattern_category"])
        writer.writerows(rows)

    return DATASET_PATH


if __name__ == "__main__":
    out = build_dataset()
    print(f"Dataset generated at {out}")
