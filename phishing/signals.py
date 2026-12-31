"""Extra signals that the 2015-era dataset does not have.

Unlike the checks in features.py, these are counts and yes/no values, and the model learns
from current websites what they mean.
"""
import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from .features import Features, base_domain, hosting_platform

# Often imitated brands, with official domains that do not start with the brand's own name.
BRANDS = {
    "adobe": (), "airbnb": (), "alibaba": (), "aliexpress": (), "allegro": (), "amazon": ("amazonaws.com", "aboutamazon.com"),
    "americanexpress": (), "apple": (), "binance": (), "bitfinex": (), "bitpanda": (), "blockchain": (), "booking": (),
    "bybit": (), "chase": (), "chatgpt": ("openai.com",), "citibank": (), "claude": ("anthropic.com",), "coinbase": (),
    "coinomi": (), "correos": (), "costco": (), "deepseek": (), "dhl": (), "discord": (), "docusign": (), "dropbox": (), "ebay": (),
    "exodus": (), "facebook": ("fb.com", "meta.com"), "fedex": (), "gemini": ("google.com",), "gmail": ("google.com",),
    "google": ("youtube.com", "android.com", "withgoogle.com"), "hdfc": ("hdfcbank.com",), "hsbc": (), "icloud": ("apple.com",),
    "instagram": ("meta.com",), "kraken": (), "ledger": (), "linkedin": (), "mastercard": (), "metamask": (),
    "microsoft": ("live.com", "office.com", "azure.com", "microsoftonline.com", "sharepoint.com"), "netflix": (),
    "office365": ("office.com", "microsoft.com"), "okta": (), "onedrive": ("live.com", "microsoft.com"), "openai": ("chatgpt.com",),
    "opensea": (), "outlook": ("live.com", "office.com", "microsoft.com"), "pancakeswap": (), "paypal": (), "paytm": (),
    "phantom": (), "playstation": (), "revolut": (), "roblox": (), "santander": (), "shopee": (), "spotify": (),
    "steamcommunity": ("steampowered.com",), "stripe": (), "telegram": ("t.me",), "tiktok": (), "trezor": (),
    "trustwallet": (), "twitter": ("x.com",), "uniswap": (), "usps": (), "verizon": (), "visa": (), "vodafone": (),
    "walmart": (), "wellsfargo": (), "whatsapp": ("meta.com",), "yahoo": (), "zoom": (),
}
COMMON_ENDINGS = {"com", "org", "net", "edu", "gov", "io", "dev", "app", "ai", "info", "biz"}
LURE_WORDS = re.compile(
    r"login|signin|verif|secur|account|update|confirm|support|wallet|bank|pay|bonus|claim|airdrop|gift|free|"
    r"unlock|recover|service|help|auth|connect|official|download", re.I)
SENSITIVE = re.compile(r"card.?num|cvv|cvc|expir|otp|passcode|\bpin\b|ssn|seed|mnemonic|recovery.?phrase|private.?key", re.I)
HIDDEN_CODE = re.compile(r"\bunescape\s*\(|\batob\s*\(|\beval\s*\(|fromCharCode|document\.write\s*\(", re.I)
SENDS_OUT = re.compile(r"api\.telegram\.org|formspree\.io|submit-form\.com|discord(app)?\.com/api/webhooks", re.I)
COPIED = re.compile(r"mirrored from|saved from url|httrack", re.I)
SWAPS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
                       "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "і": "i", "ı": "i", "ö": "o", "é": "e", "á": "a"})


def readable(host):
    """Show internationalised names as people see them: xn--pypal-4ve.com becomes pаypal.com."""
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host


def is_official(brand, host):
    site = base_domain(host)
    name, _, ending = site.partition(".")
    # paypal.com and paypal.co.uk count as PayPal's own, but paypal.xyz does not.
    own = name == brand and (ending == "com" or len(ending.split(".")[-1]) == 2)
    return own or site in BRANDS[brand]


def one_edit_apart(a, b):
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    swapped = a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]
    return a[i + 1:] == b[i + 1:] or a[i + 1:] == b[i:] or a[i:] == b[i + 1:] or swapped


def brand_in_host(host):
    """The brand whose exact name is in the address of a site that is not the brand's own."""
    words = set(re.split(r"[^a-z0-9]+", host.lower()))
    joined = host.lower().replace("-", "")
    for brand in BRANDS:
        if (brand in words or (len(brand) >= 6 and brand in joined)) and not is_official(brand, host):
            return brand
    return None


def lookalike_of(host):
    """The brand that a misspelled name imitates, such as paypa1 or micros0ft."""
    for word in re.split(r"[^\w]+", readable(host).lower()):
        if word in BRANDS or len(word) < 5:
            continue
        plain = word.translate(SWAPS).replace("rn", "m").replace("vv", "w")
        for brand in BRANDS:
            if len(brand) >= 5 and (plain == brand or (len(brand) >= 7 and one_edit_apart(plain, brand))):
                return brand
    return None


def brand_in_title(title, host):
    words = set(re.split(r"[^a-z0-9]+", title.lower()))
    joined = re.sub(r"[^a-z0-9]", "", title.lower())
    for brand in BRANDS:
        if (brand in words or (len(brand) >= 9 and brand in joined)) and not is_official(brand, host):
            return brand
    return None


def signals(page, domain_age=None):
    """Measure the page. `domain_age` is in days, or None when it is not known."""
    soup = BeautifulSoup(page.html, "html.parser")
    checks = Features(page)
    host = (urlparse(page.final_url).hostname or "").lower()
    site = base_domain(host)
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    fields = soup.find_all("input", type=lambda t: (t or "text").lower() not in ("hidden", "submit", "button"))
    field_names = " ".join(str(f.get(k, "")) for f in fields for k in ("name", "id", "placeholder", "autocomplete"))
    links = [a["href"].strip() for a in soup.find_all("a", href=True)]
    empty = sum(link in ("", "#") or link.lower().startswith("javascript:") for link in links)
    external = sum(checks._external(link) for link in links)
    scripts = len(soup.find_all("script"))
    description = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
    robots = soup.find("meta", attrs={"name": re.compile("^robots$", re.I)})
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = soup.get_text(" ", strip=True)
    name = site.split(".")[0]
    return {
        "brand_in_address": int(brand_in_host(host) is not None),
        "lookalike_name": int(lookalike_of(host) is not None),
        "brand_in_title": int(brand_in_title(title, host) is not None),
        "domain_age": domain_age,
        "free_hosting": int(hosting_platform(host) is not None),
        "unusual_ending": int(site.split(".")[-1] not in COMMON_ENDINGS and len(site.split(".")[-1]) != 2),
        "international_name": int("xn--" in host),
        "name_length": len(name),
        "name_digits": sum(c.isdigit() for c in name),
        "host_hyphens": host.count("-"),
        "lure_words": len(set(w.lower() for w in LURE_WORDS.findall(host))),
        "password_fields": sum((f.get("type") or "").lower() == "password" for f in fields),
        "sensitive_fields": len(set(w.lower() for w in SENSITIVE.findall(field_names))),
        "input_fields": len(fields),
        "links": len(links),
        "empty_link_share": round(empty / len(links), 3) if links else None,
        "external_link_share": round(external / len(links), 3) if links else None,
        "text_length": len(text),
        "scripts": scripts,
        "hidden_code": int(bool(HIDDEN_CODE.search(checks.scripts))),
        "sends_data_out": int(bool(SENDS_OUT.search(page.html))),
        "copied_page": int(bool(COPIED.search(page.html[:5000]))),
        "has_title": int(bool(title)),
        "has_description": int(bool(description and description.get("content", "").strip())),
        "hidden_from_search": int(bool(robots and "noindex" in str(robots.get("content", "")).lower())),
    }


# (name, monotonic direction: 1 means a higher value is never more suspicious)
SPEC = [
    ("brand_in_address", -1), ("lookalike_name", -1), ("brand_in_title", -1), ("domain_age", 1), ("free_hosting", 0),
    ("unusual_ending", -1), ("international_name", -1), ("name_length", 0), ("name_digits", -1), ("host_hyphens", -1),
    ("lure_words", -1), ("password_fields", 0), ("sensitive_fields", -1), ("input_fields", 0), ("links", 0),
    ("empty_link_share", -1), ("external_link_share", 0), ("text_length", 0), ("scripts", 0), ("hidden_code", 0),
    ("sends_data_out", -1), ("copied_page", -1), ("has_title", 0), ("has_description", 0), ("hidden_from_search", 0),
]
NAMES = [row[0] for row in SPEC]
MONOTONIC = [row[1] for row in SPEC]


def warnings_for(values, page):
    host = (urlparse(page.final_url).hostname or "").lower()
    title = re.search(r"<title[^>]*>(.*?)</title>", page.html, re.I | re.S)
    found = []
    if brand := lookalike_of(host):
        found.append(f"The name looks like a misspelling of {brand}")
    if brand := brand_in_host(host):
        found.append(f"Uses the name {brand}, but this is not its official address")
    if (brand := brand_in_title(title[1] if title else "", host)) and brand != brand_in_host(host):
        found.append(f"The page title mentions {brand}, but this is not its official address")
    age = values["domain_age"]
    if age is not None and age < 180:
        found.append(f"The domain was registered only {age} day{'' if age == 1 else 's'} ago")
    if values["sensitive_fields"]:
        found.append("Asks for card, PIN or wallet recovery details")
    elif values["password_fields"] and (values["free_hosting"] or values["brand_in_title"]):
        found.append("Asks for a password on a site that may not be the real one")
    if values["sends_data_out"]:
        found.append("Sends form data to an outside messaging or form service")
    if values["copied_page"]:
        found.append("The page was copied from another site")
    return found
