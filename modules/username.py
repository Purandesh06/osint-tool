"""Username presence check across public sites (Sherlock-style).

Detection types per site:
  status_code - HTTP 200 means the profile exists, 404 means it does not
  json_null   - body of "null" means the user does not exist (HN API)

A hit only shows that a profile with this handle exists. It does NOT prove
the profile belongs to the person you are researching, so verify manually.
Sites change their behaviour often; tune SITES as needed.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote

import config
from utils import USERNAME_RE, get_session

SITES = {
    "GitHub":      {"url": "https://github.com/{}", "type": "status_code"},
    "GitLab":      {"url": "https://gitlab.com/{}", "type": "status_code"},
    "Codeberg":    {"url": "https://codeberg.org/{}", "type": "status_code"},
    "Reddit":      {"url": "https://www.reddit.com/user/{}/about.json", "type": "status_code"},
    "Medium":      {"url": "https://medium.com/@{}", "type": "status_code"},
    "DEV.to":      {"url": "https://dev.to/{}", "type": "status_code"},
    "Keybase":     {"url": "https://keybase.io/{}", "type": "status_code"},
    "HackerNews":  {"url": "https://hacker-news.firebaseio.com/v0/user/{}.json", "type": "json_null",
                    "profile": "https://news.ycombinator.com/user?id={}"},
    "DockerHub":   {"url": "https://hub.docker.com/v2/users/{}/", "type": "status_code",
                    "profile": "https://hub.docker.com/u/{}"},
    "PyPI":        {"url": "https://pypi.org/user/{}/", "type": "status_code"},
    "Replit":      {"url": "https://replit.com/@{}", "type": "status_code"},
    "Kaggle":      {"url": "https://www.kaggle.com/{}", "type": "status_code"},
    "Lichess":     {"url": "https://lichess.org/api/user/{}", "type": "status_code",
                    "profile": "https://lichess.org/@/{}"},
    "Chess.com":   {"url": "https://api.chess.com/pub/player/{}", "type": "status_code",
                    "profile": "https://www.chess.com/member/{}"},
    "SoundCloud":  {"url": "https://soundcloud.com/{}", "type": "status_code"},
    "Pinterest":   {"url": "https://www.pinterest.com/{}/", "type": "status_code"},
    "Dribbble":    {"url": "https://dribbble.com/{}", "type": "status_code"},
    "Behance":     {"url": "https://www.behance.net/{}", "type": "status_code"},
    "About.me":    {"url": "https://about.me/{}", "type": "status_code"},
    "Gravatar":    {"url": "https://en.gravatar.com/{}", "type": "status_code"},
}


def check_site(name: str, cfg: dict, username: str) -> dict:
    safe_name = quote(username, safe="")
    url = cfg["url"].format(safe_name)
    profile_url = cfg.get("profile", cfg["url"]).format(safe_name)
    try:
        resp = get_session().get(url, timeout=config.HTTP_TIMEOUT, allow_redirects=True)
    except Exception as exc:  # noqa: BLE001
        return {"site": name, "status": "error", "detail": type(exc).__name__}

    if cfg["type"] == "json_null":
        found = resp.status_code == 200 and resp.text.strip() != "null"
        status = "found" if found else "not_found"
    elif resp.status_code == 200:
        status = "found"
    elif resp.status_code == 404:
        status = "not_found"
    else:  # 403 / 429 / 5xx etc.: blocked or rate-limited, result is unknown
        status = "unknown"
    return {"site": name, "status": status, "url": profile_url, "http": resp.status_code}


def run(username: str) -> dict:
    username = username.strip().lstrip("@")
    if not USERNAME_RE.match(username):
        return {"error": "Invalid username (allowed: letters, digits, . _ - up to 40 chars)"}

    results = []
    with ThreadPoolExecutor(max_workers=config.MAX_WORKERS) as pool:
        futures = [pool.submit(check_site, n, c, username) for n, c in SITES.items()]
        for fut in as_completed(futures):
            results.append(fut.result())

    results.sort(key=lambda r: r["site"].lower())
    found = [{"site": r["site"], "url": r["url"]} for r in results if r["status"] == "found"]
    return {
        "username": username,
        "sites_checked": len(results),
        "found_count": len(found),
        "found": found,
        "unknown_or_blocked": [r["site"] for r in results if r["status"] in ("unknown", "error")],
        "not_found": [r["site"] for r in results if r["status"] == "not_found"],
    }
