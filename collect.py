"""Measure current phishing and legitimate pages with the app's own code.

    python collect.py --per-class 1000

Phishing links come from Phishing.Database (MIT licence). Legitimate sites come from the Tranco
list and from the home pages of open source projects, which adds small sites and free hosting.
Pages are only downloaded as text: scripts never run and nothing from a page is saved. The
output holds the features and one-way hashes, so it contains no live phishing links.
"""
import argparse
import csv
import hashlib
import io
import os
import random
import re
import subprocess
import tempfile
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from phishing import features, signals
from phishing.age import domain_age
from phishing.features import base_domain, hosting_platform
from phishing.fetch import FetchError, fetch

PHISHING_LIST = "https://phish.co.za/latest/phishing-links-ACTIVE.txt"
NEW_REPORTS = "https://github.com/Phishing-Database/phishing"
TRANCO_LIST = "https://tranco-list.eu/top-1m.csv.zip"
OUTPUT = Path(__file__).parent / "data" / "live"
FIELDS = ["collected", "label", "source", "reported", "url_id", "site_id", *features.NAMES, *signals.NAMES]
MAX_PER_SITE = 3
MAX_PER_PLATFORM = 80  # free hosting such as vercel.app
WORKERS = 32
# Pages left behind after a site is taken down, sold or blocked. They are neither class.
DEAD = re.compile(
    r"account (has been )?suspended|suspected phishing|deceptive site|reported (as|for) phishing|"
    r"domain (name )?(is|may be) for sale|buy this domain|parked (free|domain)|page (not found|isn.t available)|"
    r"(site|deployment|project|website) (not found|is unavailable|has been (disabled|removed|blocked))|"
    r"error 404|404 not found|access denied|just a moment|attention required|verify(ing)? you are human|"
    r"checking your browser|welcome to nginx|default web page|index of /|under construction", re.I)
LOGIN = re.compile(r"log-?in|sign-?in|account|auth", re.I)


def site_of(url):
    return base_domain(urlparse(url).hostname)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def is_live_page(page):
    head = page.html[:3000].lower()
    if "<html" not in head and "<!doctype html" not in head:
        return False
    soup = BeautifulSoup(page.html, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = soup.get_text(" ", strip=True)
    # Long pages can mention these phrases normally, so only short pages are judged by their text.
    return not (DEAD.search(title) or (len(text) < 1500 and DEAD.search(text)) or len(page.html) < 300)


def inner_link(page, rng):
    """Pick another page on the same site, preferring a login page, which phishing imitates."""
    links = set()
    for a in BeautifulSoup(page.html, "html.parser").find_all("a", href=True):
        try:
            url = urldefrag(urljoin(page.final_url, a["href"].strip()))[0]
            if url.startswith("http") and site_of(url) == site_of(page.final_url) and urlparse(url).path.strip("/"):
                links.add(url)
        except ValueError:
            continue
    logins = sorted(u for u in links if LOGIN.search(u))
    return rng.choice(logins or sorted(links)) if links else None


def row(label, source, reported, page, today):
    host = urlparse(page.final_url).hostname
    return {
        "collected": today, "label": label, "source": source, "reported": reported,
        "url_id": digest(page.url), "site_id": digest(site_of(page.url)),
        **features.extract(page), **signals.signals(page, domain_age(host, timeout=8)),
    }


def measure_phishing(item, popular, today):
    """`item` is (address, source, date it was first reported or an empty string)."""
    url, source, reported = item
    page = fetch(url)
    moved = site_of(page.final_url)
    # Many phishing pages send automated visitors to the real site instead.
    if (moved != site_of(url) and moved in popular) or not is_live_page(page):
        return None
    return {**row(-1, source, reported, page, today), "_http": page.url.startswith("http://"),
            "_inner": bool(urlparse(page.url).path.strip("/"))}


def measure_legitimate(item, http_share, inner_share, today):
    """`item` is (domain, source). The shares copy the phishing pages, so that the model cannot
    tell the classes apart by how their addresses were collected."""
    domain, source = item
    rng = random.Random(domain)
    page = fetch(("http://" if rng.random() < http_share else "https://") + domain)
    if not is_live_page(page):
        return None
    link = inner_link(page, rng) if rng.random() < inner_share else None
    if link:
        page = fetch(link)
        if not is_live_page(page):
            return None
    return row(1, source, "", page, today)


def limit_per_site(items, popular_top, rng):
    """Shuffle, and keep a few addresses from each site and hosting platform."""
    items = sorted(set(items))
    rng.shuffle(items)
    sites, platforms, chosen = Counter(), Counter(), []
    for item in items:
        try:
            parts = urlparse(item[0])
            site, platform = base_domain(parts.hostname), hosting_platform(parts.hostname)
        except ValueError:
            continue
        # A well-known site's home page in a phishing list is a mistake in the list.
        if sites[site] >= MAX_PER_SITE or (site in popular_top and not parts.path.strip("/")):
            continue
        if platform and platforms[platform] >= MAX_PER_PLATFORM:
            continue
        sites[site] += 1
        platforms[platform] += 1
        chosen.append(item)
    return chosen


def limit_platforms(hosts, rng):
    return [urlparse(item[0]).hostname for item in limit_per_site([(f"https://{h}/x",) for h in hosts], set(), rng)]


def parse_reports(log, start):
    """Read `git log -p` output and return {address: date first reported, or "" before `start`}."""
    first, date = {}, ""
    for line in log:
        if line.startswith("@@@"):
            date = line[3:].strip()
        elif line.startswith("+") and not line.startswith("+++"):
            entry = line[1:].strip()
            if entry and not entry.startswith("#"):
                first.setdefault(entry if "://" in entry else "http://" + entry, date if date > start else "")
    return first


def new_reports(today, days=200):
    """Addresses added to Phishing.Database, with the date from its public history."""
    start = (datetime.fromisoformat(today) - timedelta(days=days)).date().isoformat()
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["git", "clone", "-q", f"--shallow-since={start}", NEW_REPORTS, folder], check=True)
        log = subprocess.run(
            ["git", "-C", folder, "log", "--reverse", "-p", "--unified=0", "--no-color", "--format=@@@%cs", "--",
             "additions/*links.list", "additions/*domains.list"], check=True, capture_output=True).stdout
    lines = log.decode("utf-8", "replace").splitlines()
    # The oldest commit holds everything reported before the history starts, so it has no real date.
    oldest = next((line[3:].strip() for line in lines if line.startswith("@@@")), start)
    return parse_reports(lines, oldest)


def project_sites(rng, pages=60):
    """Home pages of open source projects, found with GitHub's search."""
    headers = {"Accept": "application/vnd.github+json"}
    if token := os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    hosts = set()
    for stars in rng.sample(range(20, 600), pages):
        answer = requests.get("https://api.github.com/search/repositories", headers=headers, timeout=20,
                              params={"q": f"stars:{stars}", "per_page": 100, "page": rng.randint(1, 5)})
        if answer.status_code == 403:
            time.sleep(20)
            continue
        for repo in answer.json().get("items", []):
            try:
                hosts.add((urlparse(repo.get("homepage") or "").hostname or "").lower())
            except ValueError:
                continue
        time.sleep(2.2)  # the search allows 30 requests a minute
    return sorted(h for h in hosts if "." in h)


def run(items, measure, wanted, name):
    """Measure items in batches until enough rows are found."""
    rows, tried = [], 0
    def attempt(item):
        try:
            return measure(item)
        except FetchError:
            return None
        except Exception as error:  # one odd page must not stop the run
            print(f"  skipped a page: {type(error).__name__}")
            return None
    with ThreadPoolExecutor(WORKERS) as pool:
        while len(rows) < wanted and tried < min(len(items), wanted * 12):
            batch = items[tried:tried + WORKERS * 8]
            rows += [r for r in pool.map(attempt, batch) if r]
            tried += len(batch)
            print(f"{name}: {len(rows)} usable of {tried} tried", flush=True)
    return rows[:wanted]


def download(url):
    response = requests.get(url, timeout=(10, 120), headers={"User-Agent": "WebPhishingDetection/2.0 (student project)"})
    response.raise_for_status()
    return response.content


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--per-class", type=int, default=1000)
    wanted = parser.parse_args().per_class
    today = datetime.now(timezone.utc).date().isoformat()
    rng = random.Random(today)

    listed = download(PHISHING_LIST).decode("utf-8", "replace").split()
    reports = new_reports(today)
    with zipfile.ZipFile(io.BytesIO(download(TRANCO_LIST))) as archive:
        ranked = [line.split(",")[1] for line in archive.read(archive.namelist()[0]).decode().split() if "," in line]
    top, popular = set(ranked[:10_000]), set(ranked[:100_000])
    recent = limit_per_site([(url, "recent", date) for url, date in reports.items() if date], top, rng)
    undated = {*listed, *reports} - {url for url, date in reports.items() if date}
    older = limit_per_site([(url, "older", "") for url in undated if "://" in url], top, rng)
    print(f"{len(recent)} recent and {len(older)} older phishing links, {len(ranked)} ranked domains")

    phishing = run(recent, lambda i: measure_phishing(i, popular, today), wanted * 7 // 10, "recent phishing")
    phishing += run(older, lambda i: measure_phishing(i, popular, today), wanted - len(phishing), "older phishing")
    http_share = sum(r.pop("_http") for r in phishing) / len(phishing)
    inner_share = sum(r.pop("_inner") for r in phishing) / len(phishing)
    print(f"{http_share:.0%} of phishing links use http and {inner_share:.0%} are below the home page")

    reported = {site_of(item[0]) for item in recent + older}
    groups = {
        "popular": ([d for d in ranked[:10_000] if d not in reported], 0.4),
        "smaller": ([d for d in ranked[10_000:500_000] if d not in reported], 0.3),
        "project": (limit_platforms([d for d in project_sites(rng) if base_domain(d) not in reported | top], rng), 0.3),
    }
    rows = phishing
    for source, (domains, share) in groups.items():
        rng.shuffle(domains)
        items = [(domain, source) for domain in domains]
        rows += run(items, lambda i: measure_legitimate(i, http_share, inner_share, today), int(wanted * share), source)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT / f"{today}.csv", "w", newline="") as file:
        writer = csv.DictWriter(file, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"Saved {len(rows)} rows")


if __name__ == "__main__":
    main()
