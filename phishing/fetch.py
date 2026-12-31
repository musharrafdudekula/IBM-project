"""Download a page safely so its features can be measured."""
import ipaddress
import socket
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import requests

MAX_BYTES = 2_000_000
MAX_REDIRECTS = 5
TIMEOUT = (5, 10)
MAX_SECONDS = 25
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; WebPhishingDetection/2.0)"}


class FetchError(Exception):
    """The page could not be checked. The message is safe to show to users."""


@dataclass
class Page:
    url: str
    final_url: str
    html: str
    redirects: int
    certificate_ok: bool


def normalise_url(raw):
    url = raw.strip()
    if "://" not in url:
        url = "http://" + url
    try:
        parts = urlparse(url)
        parts.port  # raises ValueError when the port is not a number
    except ValueError as exc:
        raise FetchError("That does not look like a valid URL.") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise FetchError("Enter a web address that starts with http:// or https://.")
    return url


def check_public(host):
    """Refuse private and local addresses, so the app cannot be used to reach them."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError) as exc:
        raise FetchError("This domain does not exist or cannot be reached.") from exc
    for info in infos:
        if not ipaddress.ip_address(info[4][0].split("%")[0]).is_global:
            raise FetchError("Private and local addresses cannot be checked.")


def _get(session, url):
    """Return (response, certificate_ok). A bad certificate is a finding, not a failure."""
    options = dict(headers=HEADERS, timeout=TIMEOUT, allow_redirects=False, stream=True)
    try:
        return session.get(url, **options), True
    except requests.exceptions.SSLError:
        # The page is only read, never trusted, so load it anyway and record the bad certificate.
        requests.packages.urllib3.disable_warnings()
        return session.get(url, verify=False, **options), False


def fetch(raw_url):
    url = current = normalise_url(raw_url)
    certificate_ok = True
    deadline = time.monotonic() + MAX_SECONDS
    try:
        with requests.Session() as session:
            for redirects in range(MAX_REDIRECTS + 1):
                check_public(urlparse(current).hostname)
                response, ok = _get(session, current)
                certificate_ok = certificate_ok and ok
                with response:
                    if response.is_redirect:
                        current = normalise_url(urljoin(current, response.headers["Location"]))
                        continue
                    if response.status_code >= 400:
                        raise FetchError(f"The site answered with error {response.status_code}.")
                    body = b""
                    for chunk in response.iter_content(65536):
                        body += chunk
                        if len(body) >= MAX_BYTES or time.monotonic() > deadline:
                            break
                    html = body.decode(response.encoding or "utf-8", errors="replace")
                    return Page(url, current, html, redirects, certificate_ok)
    except (requests.RequestException, LookupError) as exc:
        raise FetchError("The page could not be loaded.") from exc
    raise FetchError("The site redirected too many times.")
