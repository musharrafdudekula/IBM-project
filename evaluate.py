"""Test on current websites, using the pages measured by collect.py.

    python evaluate.py

Writes model/metrics.json and prints the results as tables.
"""
import json

import numpy as np
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict

from phishing.features import NAMES as CHECKS
from train import NAMES, ROOT, build, load_live, load_old

FOLDS = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
NEWEST = 0.3  # share of the dated phishing pages kept for the older-to-newer test


def score(labels, risk):
    """Rates at the app's 50% threshold. `risk` is the estimated chance of phishing."""
    flagged, phishing = np.asarray(risk) >= 0.5, (labels == -1).to_numpy()
    return {
        "phishing_pages": int(phishing.sum()),
        "legitimate_pages": int((~phishing).sum()),
        "missed_phishing": round(float((~flagged[phishing]).mean()), 3),
        "false_alarms": round(float(flagged[~phishing].mean()), 3),
        "auc": round(float(roc_auc_score(phishing, risk)), 3),
    }


def unseen_sites(live, names):
    """Risk for every page from a model that was not trained on any page of that site."""
    return cross_val_predict(build(names), live[names], live["label"], groups=live["site_id"], cv=FOLDS,
                             method="predict_proba")[:, 0]


def older_to_newer(live):
    """Train on phishing reported earlier and test on phishing reported later.

    Returns the first date in the test, which rows are tested, and their risk.
    """
    dated = live.loc[(live["label"] == -1) & live["reported"].notna(), "reported"].sort_values()
    if dated.nunique() < 2:
        return None, None, None
    cutoff = dated.iloc[int(len(dated) * (1 - NEWEST))]
    if cutoff == dated.iloc[0]:
        return None, None, None
    # Legitimate sites have no report date, so a fixed 30% of them are kept for the test.
    held_back = live["site_id"].str[:4].apply(int, base=16) < 65536 * NEWEST
    test = np.where(live["label"] == -1, live["reported"].fillna("") >= cutoff, held_back)
    train = ~test & ~live["site_id"].isin(live.loc[test, "site_id"])
    model = build().fit(live.loc[train, NAMES], live.loc[train, "label"])
    return cutoff, test, model.predict_proba(live.loc[test, NAMES])[:, 0]


def evaluate(live):
    labels = live["label"]
    old_X, old_y = load_old()
    old = build(CHECKS).set_params(class_weight=None, learning_rate=0.1, min_samples_leaf=20, l2_regularization=0)
    old_risk = old.fit(old_X, old_y).predict_proba(live[CHECKS])[:, 0]
    risk = unseen_sites(live, NAMES)
    tests = {
        "First version: 20 checks, old dataset": score(labels, old_risk),
        "Same 20 checks, current sites": score(labels, unseen_sites(live, CHECKS)),
        "All signals, current sites": score(labels, risk),
    }
    cutoff, newest, newest_risk = older_to_newer(live)
    if cutoff:
        tests[f"First version, phishing reported from {cutoff}"] = score(labels[newest], old_risk[newest])
        tests[f"All signals, phishing reported from {cutoff}, trained on earlier reports"] = score(labels[newest], newest_risk)
    https = (live["https"] == 1).to_numpy()
    if labels[https].nunique() == 2:
        tests["All signals, HTTPS pages only"] = score(labels[https], risk[https])
    groups = {}
    for (label, source), rows in live.groupby(["label", "source"]).indices.items():
        wrong = (risk[rows] >= 0.5) != (label == -1)
        groups[f"{'Phishing' if label == -1 else 'Legitimate'}, {source}"] = {"pages": len(rows), "wrong": round(float(wrong.mean()), 3)}
    hosted = ((live["free_hosting"] == 1) & (labels == 1)).to_numpy()
    if hosted.any():
        groups["Legitimate, on free hosting"] = {"pages": int(hosted.sum()), "wrong": round(float((risk[hosted] >= 0.5).mean()), 3)}
    return {"tests": tests, "groups": groups}


def main():
    live = load_live()
    results = {"collected": sorted(live["collected"].unique().tolist()), **evaluate(live)}
    (ROOT / "model" / "metrics.json").write_text(json.dumps(results, indent=2) + "\n")
    print("| Test | Phishing pages | Legitimate pages | Missed phishing | False alarms | AUC |")
    print("| --- | --- | --- | --- | --- | --- |")
    for name, r in results["tests"].items():
        print(f"| {name} | {r['phishing_pages']} | {r['legitimate_pages']} | {r['missed_phishing']:.1%} | {r['false_alarms']:.1%} | {r['auc']} |")
    print("\n| Group | Pages | Judged wrongly |\n| --- | --- | --- |")
    for name, r in results["groups"].items():
        print(f"| {name} | {r['pages']} | {r['wrong']:.1%} |")


if __name__ == "__main__":
    main()
