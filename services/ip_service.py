import socket
from ipwhois import IPWhois
import requests
from typing import Dict, Any
from utils.logger import logger


def geolocate_ip(ip: str) -> Dict[str, Any] | None:
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,lat,lon,query", timeout=5)
        data = r.json()
        return data if data.get("status") == "success" else None
    except Exception as e:
        logger.debug(f"geolocate_ip error: {e}")
        return None

def analyze_ip(domain: str) -> Dict[str, Any]:
    result = {"domain": domain, "ips": [], "asn": None, "asn_org": None, "geo": None, "warnings": [], "score": 0}
    try:
        parts = socket.gethostbyname_ex(domain)
        ips = parts[2]
        result["ips"] = ips
    except Exception:
        result["warnings"].append("Impossible de résoudre l'IP du domaine")
        result["score"] += 30
        return result

    ip = result["ips"][0]
    try:
        info = IPWhois(ip).lookup_rdap(depth=1)
        result["asn"] = info.get("asn")
        result["asn_org"] = info.get("asn_description") or info.get("network", {}).get("name")
    except Exception:
        result["warnings"].append("Impossible d'obtenir ASN/whois IP")
        result["score"] += 10

    geo = geolocate_ip(ip)
    if geo:
        result["geo"] = geo
        if geo.get("country") in ["Nigeria", "Pakistan", "India", "Russia", "China"]:
            result["warnings"].append(f"Hébergement en {geo.get('country')}")
            result["score"] += 15
    else:
        result["warnings"].append("Impossible de géolocaliser l'IP")
        result["score"] += 5

    logger.debug(f"IP analysis for {domain}: {result}")
    return result
