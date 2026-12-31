"""Web Phishing Detection: Flask app. Run with `python app.py`."""
from urllib.parse import urlparse

import pandas as pd
from flask import Flask, render_template, request

from phishing import features, signals
from phishing.age import domain_age
from phishing.fetch import FetchError, fetch
from train import NAMES, load_model

app = Flask(__name__)
model = load_model()
PHISHING = list(model.classes_).index(-1)


def check(url):
    page = fetch(url)
    checks = features.extract(page)
    extra = signals.signals(page, domain_age(urlparse(page.final_url).hostname))
    row = pd.DataFrame([{**checks, **extra}])[NAMES].astype(float)
    risk = float(model.predict_proba(row)[0, PHISHING])
    if risk >= 0.5:
        level, title = "danger", "Likely phishing"
    elif risk >= 0.2:
        level, title = "caution", "Be careful"
    else:
        level, title = "ok", "No strong signs of phishing"
    return {"url": page.final_url, "risk": round(risk * 100), "level": level, "title": title,
            "warnings": signals.warnings_for(extra, page) + features.warnings_for(checks)}


@app.route("/", methods=["GET", "POST"])
def index():
    url = request.form.get("url", "").strip()
    if request.method == "GET":
        return render_template("index.html", url="")
    try:
        return render_template("index.html", url=url, result=check(url))
    except FetchError as error:
        return render_template("index.html", url=url, error=str(error)), 422


if __name__ == "__main__":
    app.run()
