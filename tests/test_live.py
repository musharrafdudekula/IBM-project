import random

import numpy as np
import pandas as pd

import collect
import evaluate
from phishing.features import NAMES
from phishing.fetch import FetchError, Page

BODY = "<html><title>{}</title><body>" + "<p>Welcome to our shop.</p>" * 30 + "{}</body></html>"


def page(url, title="Shop", extra="", final=None):
    return Page(url, final or url, BODY.format(title, extra), 0, True)


def test_dead_pages_are_left_out():
    assert collect.is_live_page(page("https://a.com/"))
    assert not collect.is_live_page(page("https://a.com/", title="404 Not Found"))
    assert not collect.is_live_page(page("https://a.com/", extra="This account has been suspended"))
    assert not collect.is_live_page(Page("https://a.com/", "https://a.com/", '{"ok": true}' * 90, 0, True))


def test_login_links_on_the_same_site_are_preferred():
    home = page("https://a.com/", extra='<a href="/news">n</a><a href="/login">l</a><a href="https://b.com/login">x</a>')
    assert collect.inner_link(home, random.Random(1)) == "https://a.com/login"


def test_choose_phishing_limits_each_site():
    lines = [f"https://p{i}.vercel.app/x" for i in range(20)] + ["https://google.com/", "bad", "http://[broken/"]
    assert len(collect.choose_phishing(lines, {"google.com"}, random.Random(1))) == collect.MAX_PER_SITE


def test_phishing_that_redirects_to_the_real_site_is_left_out(monkeypatch):
    monkeypatch.setattr(collect, "fetch", lambda url: page(url, final="https://bank.com/"))
    assert collect.measure_phishing("https://fake.example/", {"bank.com"}, "2027-01-01") is None


def test_rows_do_not_contain_links(monkeypatch):
    monkeypatch.setattr(collect, "fetch", page)
    row = collect.measure_phishing("https://fake.example/login", set(), "2027-01-01")
    assert list(row) == collect.FIELDS
    assert "fake" not in str(row)


def test_legitimate_sites_are_opened_over_http_and_https(monkeypatch):
    opened = []
    monkeypatch.setattr(collect, "fetch", lambda url: opened.append(url) or page(url))
    for number in range(20):
        collect.measure_legitimate(f"site{number}.com", "2027-01-01")
    assert {url.split(":")[0] for url in opened} == {"http", "https"}


def test_run_survives_failures():
    def measure(item):
        if item % 3 == 0:
            raise FetchError("down")
        if item % 3 == 1:
            raise RuntimeError("odd page")
        return item
    assert len(collect.run(list(range(600)), measure, 50, "test")) == 50


def live_data(dates):
    rng = np.random.default_rng(0)
    frames = []
    for number, date in enumerate(dates):
        labels = np.repeat([-1, 1], 60)
        frame = pd.DataFrame({name: np.where(rng.random(120) < 0.8, labels, -labels) for name in NAMES})
        ids = [f"{number}-{i}" for i in range(120)]
        frames.append(frame.assign(collected=date, label=labels, url_id=ids, site_id=ids))
    return pd.concat(frames, ignore_index=True)


def test_later_test_needs_two_dates():
    assert len(evaluate.evaluate(live_data(["2027-01-01"]))) == 2
    results = evaluate.evaluate(live_data(["2027-01-01", "2027-02-01"]))
    assert results["Trained on earlier sites, tested on later ones"]["phishing_pages"] == 60


def test_score_counts_errors():
    result = evaluate.score(pd.Series([-1, -1, 1, 1]), np.array([0.9, 0.1, 0.8, 0.2]))
    assert (result["missed_phishing"], result["false_alarms"]) == (0.5, 0.5)
