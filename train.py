"""Train the model used by the web app, evaluate it and write model/metrics.json.

    python train.py
"""
import json
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict

from phishing.features import COLUMNS, MONOTONIC, NAMES

ROOT = Path(__file__).parent
MODEL = ROOT / "model" / "phishing_model.joblib"


def load():
    data = pd.read_csv(ROOT / "data" / "dataset_website.csv")
    return data[COLUMNS].set_axis(NAMES, axis=1), data["Result"]


def build():
    # The constraints stop the model from treating a passed check as a reason for suspicion.
    return HistGradientBoostingClassifier(monotonic_cst=MONOTONIC, learning_rate=0.1, max_iter=200, random_state=42)


def train():
    X, y = load()
    model = build().fit(X, y)
    MODEL.parent.mkdir(exist_ok=True)
    joblib.dump({"version": sklearn.__version__, "features": NAMES, "model": model}, MODEL, compress=3)
    return model


def load_model():
    """Load the saved model, or train it if it is missing or was made for another setup."""
    try:
        saved = joblib.load(MODEL)
        if saved["version"] == sklearn.__version__ and saved["features"] == NAMES:
            return saved["model"]
    except Exception:  # an unreadable file is replaced below
        pass
    return train()


def main():
    X, y = load()
    # Many rows are identical, so keep identical rows in the same fold. Otherwise the
    # model is tested on rows it has already seen and the score looks better than it is.
    groups = X.astype(str).agg("|".join, axis=1)
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    predicted = cross_val_predict(build(), X, y, groups=groups, cv=folds)
    phishing = dict(pos_label=-1)
    metrics = {
        "rows": len(X),
        "features": len(NAMES),
        "evaluation": "5-fold cross-validation, identical rows kept together",
        "accuracy": round(accuracy_score(y, predicted), 3),
        "phishing_precision": round(precision_score(y, predicted, **phishing), 3),
        "phishing_recall": round(recall_score(y, predicted, **phishing), 3),
        "phishing_f1": round(f1_score(y, predicted, **phishing), 3),
        "confusion_matrix_phishing_legitimate": confusion_matrix(y, predicted, labels=[-1, 1]).tolist(),
    }
    train()
    (ROOT / "model" / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
