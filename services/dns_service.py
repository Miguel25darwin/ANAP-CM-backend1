import dns.resolver, dns.exception
from typing import Dict, Any
from utils.logger import logger


def analyze_dns(domain: str) -> Dict[str, Any]:
    result = {"domain": domain, "has_dns": False, "records": {}, "warnings": [], "score": 0}
    try:
        a = dns.resolver.resolve(domain, "A")
        result["records"]["A"] = [r.to_text() for r in a]
        result["has_dns"] = True
    except dns.resolver.NXDOMAIN:
        result["warnings"].append("Domaine inexistant (NXDOMAIN)")
        result["score"] += 30
        return result
    except dns.exception.DNSException:
        result["warnings"].append("Impossible de résoudre le domaine (A record)")
        result["score"] += 20
        return result

    try:
        mx = dns.resolver.resolve(domain, "MX")
        result["records"]["MX"] = [r.exchange.to_text() for r in mx]
    except Exception:
        result["warnings"].append("Aucun enregistrement MX")
        result["score"] += 10

    try:
        ns = dns.resolver.resolve(domain, "NS")
        result["records"]["NS"] = [r.to_text() for r in ns]
        for nsr in result["records"]["NS"]:
            if any(bad in nsr.lower() for bad in ["byet", "000webhost", "infinityfree"]):
                result["warnings"].append(f"Serveur DNS suspect : {nsr}")
                result["score"] += 10
    except Exception:
        result["warnings"].append("Aucun enregistrement NS")
        result["score"] += 20

    try:
        txt = dns.resolver.resolve(domain, "TXT")
        txts = [r.to_text() for r in txt]
        result["records"]["TXT"] = txts
        if not any("v=spf1" in t for t in txts):
            result["warnings"].append("Aucun SPF détecté")
            result["score"] += 10
    except Exception:
        result["warnings"].append("Pas de TXT (suspect)")
        result["score"] += 10

    logger.debug(f"DNS analysis for {domain}: {result}")
    return result
