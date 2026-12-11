"""Shared helpers: HTTP session with retries, target detection, safe execution."""
import ipaddress
import re

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

import config

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I
)
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")


def get_session() -> requests.Session:
    """Requests session with retries on transient errors and a browser-like UA."""
    session = requests.Session()
    retry = Retry(
        total=2,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "HEAD"],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": config.USER_AGENT})
    return session


def detect_target_type(target: str) -> str:
    """Guess whether the target is an email, IP, domain or username."""
    t = target.strip()
    if EMAIL_RE.match(t):
        return "email"
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    if DOMAIN_RE.match(t):
        return "domain"
    return "username"


def safe_run(func, *args, **kwargs):
    """Run func and turn any exception into {'error': ...} so one failing
    lookup never crashes the whole scan."""
    try:
        return func(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all
        return {"error": f"{type(exc).__name__}: {exc}"}
