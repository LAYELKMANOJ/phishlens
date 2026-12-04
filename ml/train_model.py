"""Train and compare Random Forest and Logistic Regression models for PhishLens."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.dataset.build_dataset import DATASET_PATH, build_dataset
from ml.feature_extraction import FEATURE_NAMES, extract_url_features, features_to_vector

ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"
MODEL_PATH = ARTIFACTS_DIR / "phishing_model.joblib"
METRICS_PATH = ARTIFACTS_DIR / "model_comparison.json"


def load_or_create_dataset() -> pd.DataFrame:
    if not DATASET_PATH.exists():
        build_dataset()
    return pd.read_csv(DATASET_PATH)


def build_feature_matrix(urls: pd.Series) -> np.ndarray:
    vectors = [features_to_vector(extract_url_features(str(u))) for u in urls]
    return np.array(vectors, dtype=float)


def evaluate_binary_classifier(name: str, model, X_test: np.ndarray, y_test: np.ndarray) -> dict:
    preds = model.predict(X_test)
    probs = model.predict_proba(X_test)[:, 1]
    cm = confusion_matrix(y_test, preds).tolist()
    return {
        "name": name,
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "precision": round(float(precision_score(y_test, preds)), 4),
        "recall": round(float(recall_score(y_test, preds)), 4),
        "f1_score": round(float(f1_score(y_test, preds)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
        "confusion_matrix": cm,
    }


def train_and_select_model() -> dict:
    df = load_or_create_dataset()
    X = build_feature_matrix(df["url"])
    y = df["label"].to_numpy(dtype=int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=14,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1,
    )
    rf_model.fit(X_train, y_train)
    rf_metrics = evaluate_binary_classifier("Random Forest", rf_model, X_test, y_test)

    lr_model = Pipeline(
        [
            ("scaler", StandardScaler()),
            ("classifier", LogisticRegression(max_iter=1000, random_state=42, C=1.5)),
        ]
    )
    lr_model.fit(X_train, y_train)
    lr_metrics = evaluate_binary_classifier("Logistic Regression", lr_model, X_test, y_test)

    # Select best model primarily by F1-score, breaking ties by ROC-AUC
    candidates = [
        (rf_metrics, rf_model),
        (lr_metrics, lr_model),
    ]
    best_metrics, best_model = max(
        candidates, key=lambda item: (item[0]["f1_score"], item[0]["roc_auc"])
    )

    if hasattr(best_model, "feature_importances_"):
        raw_importances = best_model.feature_importances_
    else:
        coefs = np.abs(best_model.named_steps["classifier"].coef_[0])
        raw_importances = coefs / (coefs.sum() or 1.0)

    feature_importance = sorted(
        [
            {"feature": fname, "importance": round(float(imp), 4)}
            for fname, imp in zip(FEATURE_NAMES, raw_importances)
        ],
        key=lambda x: x["importance"],
        reverse=True,
    )

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": best_model,
            "model_name": best_metrics["name"],
            "feature_names": FEATURE_NAMES,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "dataset_size": int(len(df)),
        },
        MODEL_PATH,
    )

    report = {
        "selected_model": best_metrics["name"],
        "selection_criterion": "F1-score (tie-break: ROC-AUC)",
        "dataset_size": int(len(df)),
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "models": [rf_metrics, lr_metrics],
        "top_features": feature_importance[:10],
        "disclaimer": (
            "PhishLens ML models act as a probabilistic phishing-risk predictor, "
            "not a guaranteed maliciousness detector."
        ),
    }

    with METRICS_PATH.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report


if __name__ == "__main__":
    summary = train_and_select_model()
    print(json.dumps(summary, indent=2))
