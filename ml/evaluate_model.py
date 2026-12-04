"""Evaluate the trained PhishLens model on the held-out dataset split."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.train_model import METRICS_PATH, MODEL_PATH, build_feature_matrix, load_or_create_dataset


def main() -> None:
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Trained model not found at {MODEL_PATH}. Run `python ml/train_model.py` first."
        )

    bundle = joblib.load(MODEL_PATH)
    model = bundle["model"]

    df = load_or_create_dataset()
    X = build_feature_matrix(df["url"])
    y = df["label"].to_numpy(dtype=int)

    _, X_test, _, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    preds = model.predict(X_test)
    print(f"Selected Model: {bundle['model_name']}")
    print(f"Dataset Size: {bundle['dataset_size']}")
    print("\nClassification Report:")
    print(classification_report(y_test, preds, target_names=["Legitimate", "Phishing"]))

    if METRICS_PATH.exists():
        print("Saved Comparison Summary:")
        print(METRICS_PATH.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
