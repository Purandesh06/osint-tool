"""OSINT modules. Each module exposes run(target) -> dict."""
from . import domain, email_osint, ip, username, web

MODULES = {
    "domain": domain,
    "ip": ip,
    "email": email_osint,
    "username": username,
    "web": web,
}

TARGET_MODULES = {
    "domain": ["domain", "web", "ip"],
    "ip": ["ip"],
    "email": ["email"],
    "username": ["username"],
}
