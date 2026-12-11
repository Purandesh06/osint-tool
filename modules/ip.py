"""IP intelligence: geolocation/ASN, reverse DNS, open ports (Shodan)."""
import ipaddress
import socket

import config
from utils import get_session, safe_run


def resolve(target: str) -> str:
    """Return an IP for a hostname (or the IP itself)."""
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        return socket.gethostbyname(target)


def geolocate(ip: str) -> dict:
    """Free, keyless lookup via ipwho.is."""
    resp = get_session().get(f"https://ipwho.is/{ip}", timeout=config.HTTP_TIMEOUT)
    resp.raise_for_status()
    d = resp.json()
    if not d.get("success", True):
        return {"error": d.get("message", "lookup failed")}
    conn = d.get("connection", {})
    return {
        "country": d.get("country"),
        "region": d.get("region"),
        "city": d.get("city"),
        "latitude": d.get("latitude"),
        "longitude": d.get("longitude"),
        "timezone": (d.get("timezone") or {}).get("id"),
        "asn": conn.get("asn"),
        "organization": conn.get("org"),
        "isp": conn.get("isp"),
        "domain": conn.get("domain"),
    }


def reverse_dns(ip: str) -> dict:
    try:
        host, aliases, _ = socket.gethostbyaddr(ip)
        return {"hostname": host, "aliases": aliases}
    except (socket.herror, socket.gaierror):
        return {"hostname": None, "aliases": []}


def internetdb(ip: str) -> dict:
    """Shodan InternetDB: free, keyless summary of open ports / CVEs."""
    resp = get_session().get(f"https://internetdb.shodan.io/{ip}", timeout=config.HTTP_TIMEOUT)
    if resp.status_code == 404:
        return {"note": "No data for this IP in InternetDB"}
    resp.raise_for_status()
    d = resp.json()
    return {
        "ports": d.get("ports", []),
        "hostnames": d.get("hostnames", []),
        "cpes": d.get("cpes", []),
        "tags": d.get("tags", []),
        "vulns": d.get("vulns", []),
    }


def shodan_host(ip: str) -> dict:
    """Full Shodan host lookup (needs SHODAN_API_KEY)."""
    if not config.SHODAN_API_KEY:
        return {"skipped": "SHODAN_API_KEY not set"}
    resp = get_session().get(
        f"https://api.shodan.io/shodan/host/{ip}",
        params={"key": config.SHODAN_API_KEY},
        timeout=config.HTTP_TIMEOUT,
    )
    if resp.status_code == 404:
        return {"note": "No information available for this IP"}
    resp.raise_for_status()
    d = resp.json()
    return {
        "org": d.get("org"),
        "os": d.get("os"),
        "last_update": d.get("last_update"),
        "ports": d.get("ports", []),
        "services": [
            {
                "port": s.get("port"),
                "transport": s.get("transport"),
                "product": s.get("product"),
                "version": s.get("version"),
            }
            for s in d.get("data", [])
        ],
    }


def run(target: str) -> dict:
    target = target.strip()
    try:
        ip = resolve(target)
    except socket.gaierror as exc:
        return {"error": f"Could not resolve {target}: {exc}"}

    result = {"ip": ip}
    addr = ipaddress.ip_address(ip)
    if addr.is_private or addr.is_loopback or addr.is_reserved:
        result["note"] = "Private/reserved address: no public data available"
        result["reverse_dns"] = safe_run(reverse_dns, ip)
        return result

    result["geolocation"] = safe_run(geolocate, ip)
    result["reverse_dns"] = safe_run(reverse_dns, ip)
    result["internetdb"] = safe_run(internetdb, ip)
    result["shodan"] = safe_run(shodan_host, ip)
    return result
