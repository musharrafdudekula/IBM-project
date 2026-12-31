"""Turn a page into the features the model was trained on.

Each function returns 1 (looks legitimate), 0 (suspicious) or -1 (looks like phishing), using
the rules of the UCI "Phishing Websites" dataset. `redirect` is the exception: the dataset
stores 0 for at most one redirect and 1 for more.
"""
import ipaddress
import re
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

SHORTENERS = {
    "adf.ly", "bc.vc", "bit.do", "bit.ly", "bitly.com", "buff.ly", "cli.gs", "cutt.ly", "cutt.us",
    "db.tt", "fic.kr", "goo.gl", "is.gd", "ity.im", "j.mp", "lnkd.in", "om.ly", "ow.ly", "po.st",
    "q.gs", "qr.ae", "qr.net", "rb.gy", "rebrand.ly", "short.ie", "short.to", "shorte.st",
    "shorturl.at", "snipurl.com", "su.pr", "t.co", "t.ly", "tiny.cc", "tinyurl.com", "to.ly",
    "tr.im", "twurl.nl", "u.to", "v.gd", "wp.me", "x.co", "yourls.org",
}
SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "net", "org"}
# Services where anyone can publish a site, so each name below them belongs to someone else.
HOSTING = {
    "000webhostapp.com", "appspot.com", "azurewebsites.net", "blogspot.com", "carrd.co", "cloudfront.net", "duckdns.org",
    "firebaseapp.com", "fly.dev", "framer.ai", "framer.app", "framer.website", "framer.wiki", "github.io", "gitlab.io",
    "glitch.me", "godaddysites.com", "herokuapp.com", "infinityfreeapp.com", "lovable.app", "myshopify.com", "netlify.app",
    "ngrok-free.app", "notion.site", "onrender.com", "pages.dev", "r2.dev", "railway.app", "readthedocs.io", "replit.app",
    "square.site", "surge.sh", "vercel.app", "web.app", "webflow.io", "weebly.com", "weeblysite.com", "wixsite.com",
    "wixstudio.com", "wordpress.com", "workers.dev",
}


def hosting_platform(host):
    """vercel.app for shop.vercel.app, or None for a site with its own domain."""
    host = (host or "").lower().strip(".")
    return next((p for p in HOSTING if host.endswith("." + p) and host != "www." + p), None)


def base_domain(host):
    """example.co.uk for shop.example.co.uk. An approximation of the public suffix list."""
    labels = (host or "").lower().strip(".").split(".")
    if platform := hosting_platform(host):
        return ".".join(labels[-platform.count(".") - 2:])
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    return ".".join(labels[-size:])


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # Browsers also accept hexadecimal and plain-number forms such as 0x58.0xCC.0xCA.0x62.
        return bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", host or "", re.I))


class Features:
    def __init__(self, page):
        self.page = page
        self.parts = urlparse(page.url)
        self.host = (self.parts.hostname or "").lower()
        self.site = base_domain(urlparse(page.final_url).hostname)
        self.soup = BeautifulSoup(page.html, "html.parser")
        self.scripts = " ".join(s.get_text() for s in self.soup.find_all("script"))

    # Address
    def ip_address(self):
        return -1 if is_ip(self.host) else 1

    def url_length(self):
        length = len(self.page.url)
        return 1 if length < 54 else 0 if length <= 75 else -1

    def shortener(self):
        return -1 if self.host.removeprefix("www.") in SHORTENERS else 1

    def at_symbol(self):
        return -1 if "@" in self.page.url else 1

    def double_slash(self):
        return -1 if self.page.url.rfind("//") > 7 else 1

    def sub_domains(self):
        if is_ip(self.host):
            return -1
        host = self.host.removeprefix("www.")
        extra = host.count(".") - base_domain(host).count(".")
        return 1 if extra <= 0 else 0 if extra == 1 else -1

    def https(self):
        if urlparse(self.page.final_url).scheme != "https":
            return -1
        return 1 if self.page.certificate_ok else 0

    def port(self):
        return 1 if self.parts.port in (None, 80, 443) else -1

    def https_in_domain(self):
        return -1 if "https" in self.host else 1

    def redirect(self):
        return 0 if self.page.redirects <= 1 else 1

    # Page content
    def _external(self, link):
        try:
            host = urlparse(urljoin(self.page.final_url, link)).hostname
        except ValueError:
            return True
        return bool(host) and base_domain(host) != self.site

    def _external_share(self, tags):
        """Percentage of (tag name, attribute) links that leave the site, or None if none exist."""
        links = [t[attr] for name, attr in tags for t in self.soup.find_all(name, attrs={attr: True})]
        return 100 * sum(map(self._external, links)) / len(links) if links else None

    def favicon(self):
        icons = self.soup.find_all("link", rel=lambda r: r and "icon" in r.lower(), href=True)
        return -1 if any(self._external(i["href"]) for i in icons) else 1

    def request_url(self):
        share = self._external_share([(n, "src") for n in ("img", "audio", "video", "embed", "iframe")])
        # The dataset only has two values here: 1 below 22%, otherwise -1.
        return 1 if share is None or share < 22 else -1

    def anchors(self):
        links = [a["href"].strip().lower() for a in self.soup.find_all("a", href=True)]
        if not links:
            return 1
        unsafe = sum(h in ("", "#") or h.startswith(("#", "javascript:")) or self._external(h) for h in links)
        share = 100 * unsafe / len(links)
        return 1 if share < 31 else 0 if share <= 67 else -1

    def links_in_tags(self):
        share = self._external_share([("link", "href"), ("script", "src")])
        return 1 if share is None or share < 17 else 0 if share <= 81 else -1

    def form_handler(self):
        results = [1]
        for form in self.soup.find_all("form", action=True):
            action = form["action"].strip().lower()
            results.append(-1 if action in ("", "about:blank") else 0 if self._external(action) else 1)
        return min(results)

    def submits_to_email(self):
        forms = self.soup.find_all("form", action=re.compile(r"^\s*mailto:", re.I))
        return -1 if forms or re.search(r"\bmail\s*\(", self.scripts) else 1

    def status_bar(self):
        return -1 if re.search(r"onmouseover[^>]*window\.status", self.page.html, re.I) else 1

    def right_click(self):
        disabled = re.search(r"event\.button\s*={2,3}\s*2|oncontextmenu\s*=\s*[\"']?\s*return false", self.page.html, re.I)
        return -1 if disabled else 1

    def popup(self):
        return -1 if re.search(r"\bprompt\s*\(", self.scripts) else 1

    def iframe(self):
        hidden = self.soup.find("iframe", attrs={"frameborder": "0"})
        return -1 if hidden else 1


# (method name, dataset column, monotonic direction, text shown when the check fails)
SPEC = [
    ("ip_address", "having_IPhaving_IP_Address", 1, "Uses an IP address instead of a domain name"),
    ("url_length", "URLURL_Length", 1, "Unusually long address"),
    ("shortener", "Shortining_Service", 1, "Hidden behind a link shortener"),
    ("at_symbol", "having_At_Symbol", 1, "Contains an @ symbol, which can hide the real destination"),
    ("double_slash", "double_slash_redirecting", 1, "Contains a second // that can redirect elsewhere"),
    ("sub_domains", "having_Sub_Domain", 1, "Has extra subdomains"),
    ("https", "SSLfinal_State", 1, "No HTTPS, or its certificate is not valid"),
    ("favicon", "Favicon", 1, "Loads its icon from another site"),
    ("port", "port", 1, "Uses a non-standard port"),
    ("https_in_domain", "HTTPS_token", 1, "Has 'https' written inside the domain name"),
    ("request_url", "Request_URL", 1, "Loads much of its media from other sites"),
    ("anchors", "URL_of_Anchor", 1, "Many links are empty or lead to other sites"),
    ("links_in_tags", "Links_in_tags", 1, "Loads many scripts or styles from other sites"),
    ("form_handler", "SFH", 1, "Has a form that is blank or sends data to another site"),
    ("submits_to_email", "Submitting_to_email", 1, "Sends form data by email"),
    ("redirect", "Redirect", 0, "Redirects more than once"),
    ("status_bar", "on_mouseover", 1, "Hides link destinations in the status bar"),
    ("right_click", "RightClick", 1, "Disables right-click"),
    ("popup", "popUpWidnow", 1, "Asks for input in a pop-up window"),
    ("iframe", "Iframe", 1, "Embeds a borderless frame"),
]
NAMES = [row[0] for row in SPEC]
COLUMNS = [row[1] for row in SPEC]
MONOTONIC = [row[2] for row in SPEC]


def extract(page):
    features = Features(page)
    return {name: getattr(features, name)() for name in NAMES}


def warnings_for(values):
    """Readable reasons for every check that did not look legitimate."""
    return [text for name, _, _, text in SPEC if (values[name] == 1 if name == "redirect" else values[name] < 1)]
