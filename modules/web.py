"""Website intelligence: headers, security headers, tech stack, page data,
robots.txt and Wayback Machine history."""
import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

import config
from utils import get_session, safe_run

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

# (technology, where to look, regex)
TECH_SIGNATURES = [
    ("WordPress", "html", r"wp-content|wp-includes"),
    ("Drupal", "html", r"Drupal\.settings|/sites/default/files"),
    ("Joomla", "html", r"/media/jui/|Joomla!"),
    ("Shopify", "html", r"cdn\.shopify\.com"),
    ("Wix", "html", r"static\.wixstatic\.com"),
    ("Squarespace", "html", r"static1\.squarespace\.com"),
    ("React", "html", r"data-reactroot|react(\.min)?\.js|__NEXT_DATA__"),
    ("Next.js", "html", r"__NEXT_DATA__|/_next/static"),
    ("Vue.js", "html", r"vue(\.min)?\.js|data-v-[0-9a-f]{6}"),
    ("Angular", "html", r"ng-version|angular(\.min)?\.js"),
    ("jQuery", "html", r"jquery(\.min)?\.js"),
    ("Bootstrap", "html", r"bootstrap(\.min)?\.(css|js)"),
    ("Google Analytics", "html", r"google-analytics\.com|googletagmanager\.com"),
    ("Cloudflare", "headers", r"cloudflare"),
    ("nginx", "headers", r"nginx"),
    ("Apache", "headers", r"apache"),
    ("Microsoft IIS", "headers", r"iis"),
    ("PHP", "headers", r"php"),
    ("ASP.NET", "headers", r"asp\.net"),
    ("Express", "headers", r"express"),
]

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def normalize_url(target: str) -> str:
    target = target.strip()
    return target if target.startswith(("http://", "https://")) else f"https://{target}"


def fetch_page(url: str):
    return get_session().get(url, timeout=config.HTTP_TIMEOUT, allow_redirects=True)


def analyze_headers(resp) -> dict:
    h = resp.headers
    present = {n: h[n] for n in SECURITY_HEADERS if n in h}
    missing = [n for n in SECURITY_HEADERS if n not in h]
    return {
        "final_url": resp.url,
        "status_code": resp.status_code,
        "server": h.get("Server"),
        "powered_by": h.get("X-Powered-By"),
        "content_type": h.get("Content-Type"),
        "redirect_chain": [r.url for r in resp.history],
        "security_headers_present": present,
        "security_headers_missing": missing,
    }


def detect_technologies(resp) -> list:
    header_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items()).lower()
    html = resp.text[:300_000]
    found = set()
    for name, where, pattern in TECH_SIGNATURES:
        haystack = header_blob if where == "headers" else html
        if re.search(pattern, haystack, re.I):
            found.add(name)
    soup = BeautifulSoup(html, "html.parser")
    gen = soup.find("meta", attrs={"name": "generator"})
    if gen and gen.get("content"):
        found.add(f"Generator: {gen['content']}")
    return sorted(found)


def analyze_page(resp) -> dict:
    soup = BeautifulSoup(resp.text[:500_000], "html.parser")
    desc = soup.find("meta", attrs={"name": "description"})
    host = urlparse(resp.url).netloc
    external = set()
    for a in soup.find_all("a", href=True):
        netloc = urlparse(a["href"]).netloc
        if netloc and netloc != host:
            external.add(netloc)
    emails = sorted(set(EMAIL_RE.findall(resp.text[:500_000])))
    return {
        "title": soup.title.string.strip() if soup.title and soup.title.string else None,
        "description": desc.get("content") if desc else None,
        "forms": len(soup.find_all("form")),
        "scripts": len(soup.find_all("script")),
        "emails_found": emails[:25],
        "external_domains": sorted(external)[:40],
    }


def robots_and_sitemap(base_url: str) -> dict:
    session = get_session()
    root = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
    out = {"robots_txt": None, "disallowed_paths": [], "sitemaps": []}
    r = session.get(f"{root}/robots.txt", timeout=config.HTTP_TIMEOUT)
    if r.status_code == 200 and "text" in r.headers.get("Content-Type", "text"):
        out["robots_txt"] = True
        for line in r.text.splitlines():
            line = line.strip()
            low = line.lower()
            if low.startswith("disallow:") and line.split(":", 1)[1].strip():
                out["disallowed_paths"].append(line.split(":", 1)[1].strip())
            elif low.startswith("sitemap:"):
                out["sitemaps"].append(line.split(":", 1)[1].strip())
        out["disallowed_paths"] = out["disallowed_paths"][:30]
    else:
        out["robots_txt"] = False
    return out


def wayback(domain: str) -> dict:
    session = get_session()
    avail = session.get(
        "https://archive.org/wayback/available",
        params={"url": domain}, timeout=config.HTTP_TIMEOUT,
    ).json()
    closest = (avail.get("archived_snapshots") or {}).get("closest") or {}

    cdx = session.get(
        "https://web.archive.org/cdx/search/cdx",
        params={"url": domain, "output": "json", "limit": 1, "fl": "timestamp,original"},
        timeout=config.HTTP_TIMEOUT,
    )
    first = None
    if cdx.status_code == 200 and cdx.text.strip():
        rows = cdx.json()
        if len(rows) > 1:
            first = rows[1][0]
    return {
        "has_snapshots": bool(closest),
        "latest_snapshot": closest.get("timestamp"),
        "latest_snapshot_url": closest.get("url"),
        "first_snapshot": first,
    }


def run(target: str) -> dict:
    url = normalize_url(target)
    domain = urlparse(url).netloc
    try:
        resp = fetch_page(url)
    except Exception as exc:  # noqa: BLE001 - site may be down; still try Wayback
        return {
            "error": f"{type(exc).__name__}: {exc}",
            "wayback": safe_run(wayback, domain),
        }
    return {
        "http": safe_run(analyze_headers, resp),
        "technologies": safe_run(detect_technologies, resp),
        "page": safe_run(analyze_page, resp),
        "robots": safe_run(robots_and_sitemap, resp.url),
        "wayback": safe_run(wayback, domain),
    }
