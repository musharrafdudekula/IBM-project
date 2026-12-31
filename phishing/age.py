"""Look up when a domain was registered, using the registries' own RDAP services."""
import threading
from datetime import datetime, timezone
from functools import lru_cache

import requests

from .features import base_domain, hosting_platform, is_ip

BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
HEADERS = {"User-Agent": "WebPhishingDetection/2.0 (student project)", "Accept": "application/rdap+json"}
_lock = threading.Lock()
_servers = None


def _server(ending, timeout):
    global _servers
    with _lock:
        if _servers is None:
            services = requests.get(BOOTSTRAP, headers=HEADERS, timeout=timeout).json()["services"]
            _servers = {name: urls[0] for names, urls in services for name in names}
    return _servers.get(ending)


@lru_cache(maxsize=20_000)
def _registered(domain, timeout):
    server = _server(domain.rsplit(".", 1)[-1], timeout)
    if not server:
        return None
    answer = requests.get(f"{server.rstrip('/')}/domain/{domain}", headers=HEADERS, timeout=timeout)
    answer.raise_for_status()
    for event in answer.json().get("events", []):
        if event.get("eventAction") == "registration":
            return datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
    return None


def domain_age(host, timeout=4):
    """Age in days, or None when it is unknown. Free hosting has no useful age of its own."""
    if not host or is_ip(host) or hosting_platform(host):
        return None
    try:
        registered = _registered(base_domain(host), timeout)
        if registered is None:
            return None
        if registered.tzinfo is None:
            registered = registered.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - registered).days)
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
        return None
