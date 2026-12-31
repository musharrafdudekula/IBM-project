"""Measure current phishing and legitimate pages with the app's own code.

    python collect.py --per-class 1000

Phishing links come from Phishing.Database (MIT licence) and legitimate sites from the Tranco
list. Pages are only downloaded as text: scripts never run and nothing from a page is saved.
The output holds the features and one-way hashes, so it contains no live phishing links.
"""
import argparse
import csv
import hashlib
import io
import random
import re
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from phishing.features import NAMES, base_domain, extract
from phishing.fetch import FetchError, fetch

PHISHING_LIST = "https://phish.co.za/latest/phishing-links-ACTIVE.txt"
TRANCO_LIST = "https://tranco-list.eu/top-1m.csv.zip"
OUTPUT = Path(__file__).parent / "data" / "live"
FIELDS = ["collected", "label", "url_id", "site_id", *NAMES]
MAX_PER_SITE = 5  # free hosting such as vercel.app holds many unrelated phishing pages
WORKERS = 24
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


def row(label, page, today):
    values = extract(page)
    return {"collected": today, "label": label, "url_id": digest(page.url), "site_id": digest(site_of(page.url)), **values}


def measure_phishing(url, popular, today):
    page = fetch(url)
    moved = site_of(page.final_url)
    # Many phishing pages send automated visitors to the real site instead.
    if (moved != site_of(url) and moved in popular) or not is_live_page(page):
        return None
    return row(-1, page, today)


def measure_legitimate(domain, today):
    rng = random.Random(domain)
    # Listed phishing links are a mix of http and https. Always using https here would let the
    # model tell the classes apart by how they were collected.
    page = fetch(rng.choice(["http://", "https://"]) + domain)
    if not is_live_page(page):
        return None
    # Phishing links usually point below the home page. Using only home pages here would let
    # the model tell the classes apart by address length alone.
    link = inner_link(page, rng) if rng.random() < 0.7 else None
    if link:
        page = fetch(link)
        if not is_live_page(page):
            return None
    return row(1, page, today)


def choose_phishing(lines, popular_top, rng):
    urls = sorted({line.strip() for line in lines if line.strip().startswith(("http://", "https://"))})
    rng.shuffle(urls)
    seen, chosen = Counter(), []
    for url in urls:
        try:
            site, path = site_of(url), urlparse(url).path.strip("/")
        except ValueError:
            continue
        if seen[site] >= MAX_PER_SITE or (site in popular_top and not path):
            continue
        seen[site] += 1
        chosen.append(url)
    return chosen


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

    lines = download(PHISHING_LIST).decode("utf-8", "replace").splitlines()
    with zipfile.ZipFile(io.BytesIO(download(TRANCO_LIST))) as archive:
        ranked = [line.split(",")[1] for line in archive.read(archive.namelist()[0]).decode().split() if "," in line]
    print(f"{len(lines)} phishing links and {len(ranked)} ranked domains")

    urls = choose_phishing(lines, set(ranked[:10_000]), rng)
    reported = {site_of(u) for u in urls}
    # Half well-known sites and half smaller ones, because small sites are easier to misjudge.
    well_known = [d for d in ranked[:10_000] if d not in reported]
    smaller = [d for d in ranked[10_000:500_000] if d not in reported]
    rng.shuffle(well_known)
    rng.shuffle(smaller)
    domains = [d for pair in zip(well_known, smaller) for d in pair]

    popular = set(ranked[:100_000])
    rows = run(urls, lambda u: measure_phishing(u, popular, today), wanted, "phishing")
    rows += run(domains, lambda d: measure_legitimate(d, today), wanted, "legitimate")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT / f"{today}.csv", "w", newline="") as file:
        writer = csv.DictWriter(file, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"Saved {len(rows)} rows")


if __name__ == "__main__":
    main()
