"""Test on current websites, using the pages measured by collect.py.

    python evaluate.py

Writes model/live_metrics.json and prints a table.
"""
import json
from pathlib import Path

import pandas as pd
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict

from phishing.features import NAMES
from train import build, load

ROOT = Path(__file__).parent


def load_live(folder=ROOT / "data" / "live"):
    data = pd.concat([pd.read_csv(f) for f in sorted(folder.glob("*.csv"))], ignore_index=True)
    return data.sort_values("collected", kind="stable").drop_duplicates("url_id").reset_index(drop=True)


def score(labels, risk):
    """Rates at the app's 50% threshold. `risk` is the estimated chance of phishing."""
    flagged, phishing = risk >= 0.5, (labels == -1).to_numpy()
    return {
        "phishing_pages": int(phishing.sum()),
        "legitimate_pages": int((~phishing).sum()),
        "missed_phishing": round(float((~flagged[phishing]).mean()), 3),
        "false_alarms": round(float(flagged[~phishing].mean()), 3),
        "auc": round(float(roc_auc_score(phishing, risk)), 3),
    }


def evaluate(live):
    X, y = live[NAMES], live["label"]
    old_X, old_y = load()
    results = {"Old dataset model on current sites": score(y, build().fit(old_X, old_y).predict_proba(X)[:, 0])}
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    risk = cross_val_predict(build(), X, y, groups=live["site_id"], cv=folds, method="predict_proba")[:, 0]
    results["Trained on current sites, tested on unseen sites"] = score(y, risk)

    newest = live["collected"] == live["collected"].max()
    # Sites from earlier collections are left out, so the model has never seen the tested sites.
    later = newest & ~live["site_id"].isin(live.loc[~newest, "site_id"])
    if live.loc[~newest, "label"].nunique() == 2 and live.loc[later, "label"].nunique() == 2:
        model = build().fit(X[~newest], y[~newest])
        results["Trained on earlier sites, tested on later ones"] = score(y[later], model.predict_proba(X[later])[:, 0])
    return results


def main():
    live = load_live()
    results = evaluate(live)
    summary = {"collected": sorted(live["collected"].unique().tolist()), "results": results}
    (ROOT / "model" / "live_metrics.json").write_text(json.dumps(summary, indent=2) + "\n")
    print("| Test | Phishing pages | Legitimate pages | Missed phishing | False alarms | AUC |")
    print("| --- | --- | --- | --- | --- | --- |")
    for name, r in results.items():
        print(f"| {name} | {r['phishing_pages']} | {r['legitimate_pages']} | {r['missed_phishing']:.1%} | {r['false_alarms']:.1%} | {r['auc']} |")


if __name__ == "__main__":
    main()
