"""ML model loading and inference service for URL phishing risk prediction."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

import joblib
import numpy as np

from ml.feature_extraction import FEATURE_NAMES, features_to_vector
from ml.train_model import METRICS_PATH, MODEL_PATH, train_and_select_model


@lru_cache(maxsize=1)
def _load_bundle() -> dict[str, Any]:
    if not MODEL_PATH.exists():
        train_and_select_model()
    return joblib.load(MODEL_PATH)


def get_model_comparison_metrics() -> dict[str, Any]:
    """Load saved Random Forest vs Logistic Regression comparison metrics."""
    if not METRICS_PATH.exists():
        train_and_select_model()
    return json.loads(METRICS_PATH.read_text(encoding="utf-8"))


def predict_url_probability(features: dict[str, Any]) -> tuple[float, str]:
    """Predict phishing risk probability (0.0 - 1.0) for extracted URL features."""
    bundle = _load_bundle()
    model = bundle["model"]
    vector = np.array([features_to_vector(features)], dtype=float)
    prob = float(model.predict_proba(vector)[0][1])
    return round(prob, 4), str(bundle.get("model_name", "Random Forest"))


def get_public_features(features: dict[str, Any]) -> dict[str, Any]:
    """Strip private keys and expose clean feature dictionary for API responses."""
    clean = {name: features[name] for name in FEATURE_NAMES if name in features}
    meta = features.get("_meta", {})
    clean["scheme"] = meta.get("scheme", "none")
    clean["hostname"] = meta.get("hostname", "")
    clean["registrable_domain"] = meta.get("registrable_domain", "")
    clean["tld"] = meta.get("tld", "")
    clean["matched_keywords"] = meta.get("matched_keywords", [])
    clean["matched_brands"] = meta.get("matched_brands", [])
    return clean
