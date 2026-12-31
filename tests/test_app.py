import pytest

import app as web
from phishing import fetch as fetching
from phishing.features import base_domain, extract, warnings_for
from phishing.fetch import FetchError, Page, check_public, normalise_url

SAFE = """<head><link rel="icon" href="/icon.png"><script src="/app.js"></script></head>
<a href="/about">About</a><a href="https://shop.example.com/">Shop</a>
<img src="/logo.png"><form action="/login"></form>"""
FAKE = """<head><link rel="shortcut icon" href="https://realbank.com/i.ico"></head>
<a href="#">Help</a><a href="javascript:void(0)">Terms</a><img src="https://realbank.com/logo.png">
<form action="https://collector.example.net/x"></form><iframe frameborder="0"></iframe>
<body oncontextmenu="return false">"""


def page(url="https://example.com/", html=SAFE, redirects=0, certificate_ok=True):
    return Page(url, url, html, redirects, certificate_ok)


def test_ordinary_page_has_no_warnings():
    assert warnings_for(extract(page())) == []


def test_suspicious_page_is_flagged():
    values = extract(page("http://192.0.2.1:8080/https://realbank.com/@login", FAKE))
    for name in ("ip_address", "at_symbol", "double_slash", "https", "port", "favicon", "request_url",
                 "anchors", "right_click", "iframe"):
        assert values[name] == -1, name
    assert values["form_handler"] == 0


@pytest.mark.parametrize("url,name,expected", [
    ("https://bit.ly/abc", "shortener", -1),
    ("https://reddit.com/", "shortener", 1),
    ("https://www.example.co.uk/", "sub_domains", 1),
    ("https://a.example.com/", "sub_domains", 0),
    ("https://a.b.example.com/", "sub_domains", -1),
    ("https://https-bank.com/", "https_in_domain", -1),
    ("https://example.com/" + "a" * 80, "url_length", -1),
])
def test_address_rules(url, name, expected):
    assert extract(page(url))[name] == expected


def test_bad_certificate_and_redirects():
    values = extract(page(redirects=3, certificate_ok=False))
    assert (values["https"], values["redirect"]) == (0, 1)


def test_base_domain():
    assert base_domain("shop.example.co.uk") == "example.co.uk"
    assert base_domain("www.example.com") == "example.com"


@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"])
def test_private_addresses_are_refused(host):
    with pytest.raises(FetchError):
        check_public(host)


@pytest.mark.parametrize("url", ["ftp://example.com", "http://", "javascript://x", "http://a:port/"])
def test_invalid_urls_are_refused(url):
    with pytest.raises(FetchError):
        normalise_url(url)


def test_redirect_to_private_address_is_refused(monkeypatch):
    class Redirect:
        is_redirect, headers = True, {"Location": "http://127.0.0.1/admin"}
        def __enter__(self): return self
        def __exit__(self, *_): return False
    monkeypatch.setattr(fetching, "_get", lambda *_: (Redirect(), True))
    with pytest.raises(FetchError, match="Private"):
        fetching.fetch("http://8.8.8.8/")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(web, "domain_age", lambda _: 4000)
    return web.app.test_client()


def test_home_page(client):
    assert client.get("/").status_code == 200


ORDINARY = "<title>Garden club</title><meta name='description' content='Our club'>" + SAFE + "".join(
    f'<p>News from the garden club, part {i}.</p><a href="/news/{i}">Read more</a>' for i in range(60))


@pytest.mark.parametrize("sample,text", [
    (page(html=ORDINARY), "No strong signs of phishing"),
    (page("http://paypa1-login.example.top/", FAKE.replace("<head>", "<head><title>PayPal: Log in</title>")), "misspelling of paypal"),
])
def test_verdicts(client, monkeypatch, sample, text):
    monkeypatch.setattr(web, "fetch", lambda _: sample)
    assert text in client.post("/", data={"url": sample.url}).text


def test_page_that_cannot_load_gives_no_verdict(client):
    response = client.post("/", data={"url": "http://127.0.0.1"})
    assert response.status_code == 422
    assert "Could not check this link" in response.text
    assert "Likely phishing" not in response.text


def test_input_is_escaped(client):
    assert "<script>alert" not in client.post("/", data={"url": "<script>alert(1)</script>"}).text
