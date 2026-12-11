"""Domain intelligence: WHOIS, DNS records, SPF/DMARC, subdomains (crt.sh)."""
import dns.exception
import dns.resolver
import whois

import config
from utils import get_session, safe_run

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]
DNS_ERRORS = (
    dns.resolver.NoAnswer,
    dns.resolver.NXDOMAIN,
    dns.resolver.NoNameservers,
    dns.exception.Timeout,
)


def _clean(value):
    """Make WHOIS values JSON-friendly (datetimes -> str, sets -> lists)."""
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        return [_clean(v) for v in value]
    return str(value)


def _resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = config.HTTP_TIMEOUT
    return resolver


def whois_lookup(domain: str) -> dict:
    w = whois.whois(domain)
    fields = [
        "registrar", "org", "country", "creation_date", "expiration_date",
        "updated_date", "name_servers", "status", "emails",
    ]
    return {f: _clean(w.get(f)) for f in fields}


def dns_records(domain: str) -> dict:
    resolver = _resolver()
    out = {}
    for rtype in RECORD_TYPES:
        try:
            out[rtype] = [r.to_text() for r in resolver.resolve(domain, rtype)]
        except DNS_ERRORS:
            out[rtype] = []
    return out


def email_security(domain: str, txt_records: list) -> dict:
    """Look for SPF and DMARC policies (useful for spoofing-risk assessment)."""
    spf = [t for t in txt_records if "v=spf1" in t.lower()]
    dmarc = []
    try:
        answers = _resolver().resolve(f"_dmarc.{domain}", "TXT")
        dmarc = [r.to_text() for r in answers]
    except DNS_ERRORS:
        pass
    return {"spf": spf, "dmarc": dmarc, "has_spf": bool(spf), "has_dmarc": bool(dmarc)}


def subdomains(domain: str) -> list:
    """Passive subdomain discovery from Certificate Transparency logs."""
    session = get_session()
    resp = session.get(
        "https://crt.sh/",
        params={"q": f"%.{domain}", "output": "json"},
        timeout=config.HTTP_TIMEOUT * 2,
    )
    resp.raise_for_status()
    found = set()
    for entry in resp.json():
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lower().removeprefix("*.")
            if name.endswith(domain):
                found.add(name)
    return sorted(found)


def run(domain: str) -> dict:
    domain = domain.strip().lower()
    dns_data = safe_run(dns_records, domain)
    txt = dns_data.get("TXT", []) if isinstance(dns_data, dict) else []
    return {
        "whois": safe_run(whois_lookup, domain),
        "dns": dns_data,
        "email_security": safe_run(email_security, domain, txt),
        "subdomains": safe_run(subdomains, domain),
    }
