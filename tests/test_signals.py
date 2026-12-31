from datetime import datetime, timedelta, timezone

import pytest
import requests

from phishing import age
from phishing.features import base_domain
from phishing.fetch import Page
from phishing.signals import NAMES, brand_in_host, lookalike_of, signals, warnings_for


def page(url, html):
    return Page(url, url, html, 0, True)


@pytest.mark.parametrize("host,used,imitated", [
    ("www.paypal.com", None, None),
    ("paypal.co.uk", None, None),
    ("docs.google.com", None, None),
    ("musharraf-dudekula.vercel.app", None, None),
    ("secure-paypal.net", "paypal", None),
    ("paypal.xyz", "paypal", None),
    ("booking-dotcom.netlify.app", "booking", None),
    ("paypa1.com", None, "paypal"),
    ("micros0ft-login.com", None, "microsoft"),
    ("xn--pypal-4ve.com", None, "paypal"),
])
def test_brand_names(host, used, imitated):
    assert (brand_in_host(host), lookalike_of(host)) == (used, imitated)


def test_hosted_sites_belong_to_different_people():
    assert base_domain("shop.vercel.app") == "shop.vercel.app"
    assert base_domain("a.shop.vercel.app") == "shop.vercel.app"
    assert base_domain("vercel.app") == "vercel.app"


def test_fake_login_page():
    html = '<title>Netflix - Sign in</title><form><input name="email"><input type="password"><input name="cvv"></form>'
    target = page("https://member-update.pages.dev/", html)
    values = signals(target, 12)
    assert list(values) == NAMES
    assert (values["brand_in_title"], values["free_hosting"], values["password_fields"], values["sensitive_fields"]) == (1, 1, 1, 1)
    text = " ".join(warnings_for(values, target))
    assert "netflix" in text and "12 days" in text and "card" in text


def test_ordinary_page_has_no_extra_warnings():
    target = page("https://example.com/", "<title>Garden tips</title><p>Hello</p>")
    assert warnings_for(signals(target, 4000), target) == []


def test_domain_age(monkeypatch):
    registered = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()

    class Answer:
        def __init__(self, data): self.data = data
        def raise_for_status(self): pass
        def json(self): return self.data

    def get(url, **_):
        if url == age.BOOTSTRAP:
            return Answer({"services": [[["com"], ["https://rdap.example/"]]]})
        return Answer({"events": [{"eventAction": "registration", "eventDate": registered}]})
    monkeypatch.setattr(age.requests, "get", get)
    monkeypatch.setattr(age, "_servers", None)
    age._registered.cache_clear()
    assert age.domain_age("www.thirty.com") == 30
    assert age.domain_age("shop.vercel.app") is None
    assert age.domain_age("site.unknown") is None


def test_domain_age_is_unknown_when_the_lookup_fails(monkeypatch):
    def fail(*_, **__):
        raise requests.ConnectionError
    monkeypatch.setattr(age.requests, "get", fail)
    age._registered.cache_clear()
    assert age.domain_age("other.com") is None
