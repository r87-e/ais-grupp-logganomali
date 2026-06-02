"""
train.py
Trains a baseline anomaly detector on synthetic security logs.
Pipeline: TfidfVectorizer + IsolationForest (unsupervised).
Prints precision/recall against ground-truth labels, saves model to disk.
"""

import os
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report, precision_score, recall_score

# ---- Config ----
DATA_FILE = "logs.csv"
MODEL_FILE = "model.joblib"
VECTORIZER_FILE = "vectorizer.joblib"
CONTAMINATION = 0.06   # matches injected anomaly fraction in generate_data.py
RANDOM_STATE = 42


def load_or_generate() -> pd.DataFrame:
    if not os.path.exists(DATA_FILE):
        print(f"{DATA_FILE} not found. Generating synthetic data now...")
        import generate_data
        df = generate_data.build_dataset()
        df.to_csv(DATA_FILE, index=False)
    else:
        df = pd.read_csv(DATA_FILE)
    return df


def main():
    df = load_or_generate()
    lines = df["line"].tolist()
    true_labels = df["label"].tolist()   # 1 = anomaly, 0 = normal

    print(f"Dataset: {len(lines)} log lines, {sum(true_labels)} labeled anomalies.")

    # --- Vectorize ---
    vectorizer = TfidfVectorizer(
        analyzer="word",
        token_pattern=r"[A-Za-z0-9_./:-]+",
        max_features=500,
    )
    X = vectorizer.fit_transform(lines)

    # --- Train IsolationForest ---
    clf = IsolationForest(
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_estimators=150,
    )
    clf.fit(X)

    # IsolationForest returns -1 (anomaly) or +1 (normal). Convert to 1/0.
    raw_preds = clf.predict(X)
    preds = [1 if p == -1 else 0 for p in raw_preds]

    # --- Evaluate against ground truth ---
    precision = precision_score(true_labels, preds, zero_division=0)
    recall = recall_score(true_labels, preds, zero_division=0)

    print("\n--- Evaluation against ground-truth labels ---")
    print(classification_report(true_labels, preds, target_names=["normal", "anomaly"]))
    print(f"Precision (anomaly class): {precision:.3f}")
    print(f"Recall    (anomaly class): {recall:.3f}")

    # --- Save ---
    joblib.dump(clf, MODEL_FILE)
    joblib.dump(vectorizer, VECTORIZER_FILE)
    print(f"\nModel saved to {MODEL_FILE}")
    print(f"Vectorizer saved to {VECTORIZER_FILE}")

    # --- Print a few flagged examples ---
    flagged = [lines[i] for i, p in enumerate(preds) if p == 1]
    print(f"\nSample flagged lines ({min(3, len(flagged))} of {len(flagged)}):")
    for line in flagged[:3]:
        print(f"  {line}")


if __name__ == "__main__":
    main()
