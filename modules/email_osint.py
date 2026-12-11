"""Email intelligence: validation, MX, disposable check, Gravatar, breaches.

Named email_osint.py (not email.py) so it never shadows Python's stdlib `email`.
"""
import hashlib

import config
from utils import get_session, safe_run

DISPOSABLE_DOMAINS = {
    "mailinator.com", "10minutemail.com", "guerrillamail.com", "tempmail.com",
    "yopmail.com", "trashmail.com", "sharklasers.com", "getnada.com",
    "throwawaymail.com", "dispostable.com", "maildrop.cc", "temp-mail.org",
}
FREE_PROVIDERS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com",
    "proton.me", "protonmail.com", "aol.com", "zoho.com", "gmx.com",
}


def validate(email: str) -> dict:
    from email_validator import EmailNotValidError, validate_email

    try:
        info = validate_email(email, check_deliverability=True)
    except EmailNotValidError as exc:
        return {"valid": False, "reason": str(exc)}
    domain = info.domain.lower()
    return {
        "valid": True,
        "normalized": info.normalized,
        "local_part": info.local_part,
        "domain": domain,
        "mx": [f"{pref} {host}" for pref, host in (getattr(info, "mx", None) or [])],
        "is_disposable": domain in DISPOSABLE_DOMAINS,
        "is_free_provider": domain in FREE_PROVIDERS,
    }


def gravatar(email: str) -> dict:
    """A Gravatar hit confirms the address is tied to a public avatar profile."""
    digest = hashlib.md5(email.strip().lower().encode()).hexdigest()  # noqa: S324 (Gravatar spec)
    resp = get_session().get(
        f"https://www.gravatar.com/avatar/{digest}",
        params={"d": "404"},
        timeout=config.HTTP_TIMEOUT,
    )
    exists = resp.status_code == 200
    return {
        "has_gravatar": exists,
        "profile_url": f"https://gravatar.com/{digest}" if exists else None,
    }


def hibp_breaches(email: str) -> dict:
    """HaveIBeenPwned v3 (paid API key required)."""
    if not config.HIBP_API_KEY:
        return {"skipped": "HIBP_API_KEY not set"}
    resp = get_session().get(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
        params={"truncateResponse": "false"},
        headers={"hibp-api-key": config.HIBP_API_KEY, "user-agent": "osint-tool"},
        timeout=config.HTTP_TIMEOUT,
    )
    if resp.status_code == 404:
        return {"breached": False, "breaches": []}
    if resp.status_code == 429:
        return {"error": "HIBP rate limit hit, retry later"}
    resp.raise_for_status()
    breaches = [
        {
            "name": b.get("Name"),
            "date": b.get("BreachDate"),
            "data_classes": b.get("DataClasses", []),
        }
        for b in resp.json()
    ]
    return {"breached": True, "count": len(breaches), "breaches": breaches}


def hunter_verify(email: str) -> dict:
    """Hunter.io deliverability check (free tier available)."""
    if not config.HUNTER_API_KEY:
        return {"skipped": "HUNTER_API_KEY not set"}
    resp = get_session().get(
        "https://api.hunter.io/v2/email-verifier",
        params={"email": email, "api_key": config.HUNTER_API_KEY},
        timeout=config.HTTP_TIMEOUT,
    )
    resp.raise_for_status()
    d = resp.json().get("data", {})
    return {
        "status": d.get("status"),
        "score": d.get("score"),
        "webmail": d.get("webmail"),
        "disposable": d.get("disposable"),
        "accept_all": d.get("accept_all"),
        "sources_found": len(d.get("sources", [])),
    }


def run(email: str) -> dict:
    email = email.strip()
    return {
        "validation": safe_run(validate, email),
        "gravatar": safe_run(gravatar, email),
        "breaches": safe_run(hibp_breaches, email),
        "hunter": safe_run(hunter_verify, email),
    }
