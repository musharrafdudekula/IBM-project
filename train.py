"""Train the model used by the web app on the websites measured by collect.py.

    python train.py
"""
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier

from phishing import features, signals

ROOT = Path(__file__).parent
MODEL = ROOT / "model" / "phishing_model.joblib"
LIVE = ROOT / "data" / "live"
NAMES = features.NAMES + signals.NAMES
SAME_PAGE = ["text_length", "links", "scripts", "input_fields"]
MAX_COPIES = 3
DIRECTIONS = dict(zip(NAMES, features.MONOTONIC + signals.MONOTONIC))


def load_old():
    """The 2015-era dataset, which only has the 20 checks."""
    data = pd.read_csv(ROOT / "data" / "dataset_website.csv")
    return data[features.COLUMNS].set_axis(features.NAMES, axis=1), data["Result"]


def load_live(folder=LIVE):
    """Every collection, keeping the first measurement of each address and few copies of a page."""
    data = pd.concat([pd.read_csv(f) for f in sorted(folder.glob("*.csv"))], ignore_index=True)
    data = data.sort_values("collected", kind="stable").drop_duplicates("url_id")
    # Phishing kits are copied to many sites. Too many copies would make the test look too easy.
    copies = data.groupby(["label", *SAME_PAGE], dropna=False).cumcount()
    return data[copies < MAX_COPIES].reset_index(drop=True)


def build(names=NAMES):
    # The directions stop the model from treating a warning sign as a reason for trust.
    return HistGradientBoostingClassifier(
        monotonic_cst=[DIRECTIONS[n] for n in names], class_weight="balanced", learning_rate=0.05, max_iter=200,
        min_samples_leaf=15, l2_regularization=1.0, random_state=42)


def train():
    live = load_live()
    model = build().fit(live[NAMES], live["label"])
    MODEL.parent.mkdir(exist_ok=True)
    joblib.dump({"key": key(), "model": model}, MODEL, compress=3)
    return model


def key():
    """Changes when the library, the features or the data change, so an outdated model is replaced."""
    return sklearn.__version__, NAMES, sorted((f.name, f.stat().st_size) for f in LIVE.glob("*.csv"))


def load_model():
    """Load the saved model, or train it if it is missing or outdated."""
    try:
        saved = joblib.load(MODEL)
        if saved["key"] == key():
            return saved["model"]
    except Exception:  # an unreadable file is replaced below
        pass
    return train()


if __name__ == "__main__":
    train()
    print(f"Saved {MODEL}")
