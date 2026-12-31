import random

import numpy as np
import pandas as pd

import pytest

import collect
import evaluate
import train
from phishing import features, signals
from phishing.fetch import FetchError, Page

BODY = "<html><title>{}</title><body>" + "<p>Welcome to our shop.</p>" * 30 + "{}</body></html>"


def page(url, title="Shop", extra="", final=None):
    return Page(url, final or url, BODY.format(title, extra), 0, True)


@pytest.fixture(autouse=True)
def no_lookups(monkeypatch):
    monkeypatch.setattr(collect, "domain_age", lambda host, timeout: 900)


def test_dead_pages_are_left_out():
    assert collect.is_live_page(page("https://a.com/"))
    assert not collect.is_live_page(page("https://a.com/", title="404 Not Found"))
    assert not collect.is_live_page(page("https://a.com/", extra="This account has been suspended"))
    assert not collect.is_live_page(Page("https://a.com/", "https://a.com/", '{"ok": true}' * 90, 0, True))


def test_login_links_on_the_same_site_are_preferred():
    home = page("https://a.com/", extra='<a href="/news">n</a><a href="/login">l</a><a href="https://b.com/login">x</a>')
    assert collect.inner_link(home, random.Random(1)) == "https://a.com/login"


def test_each_site_and_platform_is_limited():
    items = [(f"https://a.com/{i}",) for i in range(20)] + [(f"https://p{i}.vercel.app/",) for i in range(200)]
    chosen = collect.limit_per_site(items + [("https://google.com/",), ("http://[broken/",)], {"google.com"}, random.Random(1))
    assert len(chosen) == collect.MAX_PER_SITE + collect.MAX_PER_PLATFORM


def test_report_dates_come_from_the_history():
    log = ["@@@2026-06-01", "+++ b/links.list", "+https://old.example/x", "@@@2026-08-02", "+new.example", "+https://old.example/x"]
    assert collect.parse_reports(log, "2026-06-01") == {"https://old.example/x": "", "http://new.example": "2026-08-02"}


def test_phishing_that_redirects_to_the_real_site_is_left_out(monkeypatch):
    monkeypatch.setattr(collect, "fetch", lambda url: page(url, final="https://bank.com/"))
    assert collect.measure_phishing(("https://fake.example/", "recent", ""), {"bank.com"}, "2027-01-01") is None


def test_rows_do_not_contain_links(monkeypatch):
    monkeypatch.setattr(collect, "fetch", page)
    row = collect.measure_phishing(("http://fake.example/login", "recent", "2026-12-01"), set(), "2027-01-01")
    assert row.pop("_http") and row.pop("_inner")
    assert list(row) == collect.FIELDS
    assert "fake" not in str(row)


def test_legitimate_sites_copy_the_phishing_link_mix(monkeypatch):
    opened = []
    monkeypatch.setattr(collect, "fetch", lambda url: opened.append(url) or page(url, extra='<a href="/login">l</a>'))
    for number in range(40):
        collect.measure_legitimate((f"site{number}.com", "smaller"), 0.5, 0, "2027-01-01")
    assert {url.split(":")[0] for url in opened} == {"http", "https"}
    assert len(opened) == 40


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
    labels = np.repeat([-1, 1], 200)
    names = features.NAMES + signals.NAMES
    data = pd.DataFrame({name: np.where(rng.random(400) < 0.8, labels, -labels) for name in names})
    ids = [collect.digest(str(i)) for i in range(400)]
    reported = [dates[i % len(dates)] if i < 200 else None for i in range(400)]
    return data.assign(collected="2027-01-01", label=labels, source="recent", reported=reported, url_id=ids, site_id=ids)


def test_copies_of_a_page_are_limited(tmp_path):
    data = live_data(["2026-08-01"])
    data["text_length"] = np.where(data["label"] == -1, 28, range(400))
    data.assign(links=0, scripts=1, input_fields=0).to_csv(tmp_path / "a.csv", index=False)
    assert train.load_live(tmp_path)["label"].value_counts().to_dict() == {1: 200, -1: train.MAX_COPIES}


def test_older_to_newer_needs_two_dates():
    assert evaluate.older_to_newer(live_data(["2026-08-01"])) == (None, None, None)
    data = live_data(["2026-08-01", "2026-09-01", "2026-12-01"])
    cutoff, tested, risk = evaluate.older_to_newer(data)
    assert cutoff == "2026-12-01"
    assert (data["label"][tested] == -1).sum() == 66
    assert len(risk) == tested.sum()


def test_score_counts_errors():
    result = evaluate.score(pd.Series([-1, -1, 1, 1]), np.array([0.9, 0.1, 0.8, 0.2]))
    assert (result["missed_phishing"], result["false_alarms"]) == (0.5, 0.5)
