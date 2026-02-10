import validators, tldextract, whois, socket, ssl
from datetime import datetime
from typing import Dict, Any
from services.dns_service import analyze_dns
from services.ip_service import analyze_ip
from utils.logger import logger
import requests
import os
SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY")

def get_domain_age_days(domain: str):
    try:
        w = whois.whois(domain)
        cd = w.creation_date
        if isinstance(cd, list):
            cd = cd[0]
        if not cd:
            return None
        if isinstance(cd, str):
            cd = datetime.fromisoformat(cd)
        return (datetime.utcnow() - cd).days
    except Exception:
        return None

def get_ssl_info(domain: str, port=443, timeout=5):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                issuer = cert.get("issuer")
                expires = None
                if not_after:
                    try:
                        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    except Exception:
                        expires = None
                return {"expires": expires, "issuer": issuer}
    except Exception:
        return None

def google_safe_browsing_check(url: str) -> Dict[str,Any]:
    if not SAFE_BROWSING_API_KEY:
        return {"google_status": "error", "reason": "API Key missing"}
    api_url = f"https://safebrowsing.googleapis.com/v5/threatMatches:find?key={SAFE_BROWSING_API_KEY}"
    body = {
        "client": {"clientId": "ANAP-CM", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE","SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    try:
        r = requests.post(api_url, json=body, timeout=6)
        if r.status_code != 200:
            return {"google_status": "error", "reason": f"HTTP {r.status_code}"}
        data = r.json()
        if "matches" in data:
            return {"google_status": "dangerous", "matches": data["matches"]}
        return {"google_status": "safe"}
    except Exception as e:
        logger.debug(f"GSB error: {e}")
        return {"google_status": "error", "reason": str(e)}

def analyze_url(url: str) -> Dict[str, Any]:
    """
    Analyse une URL après avoir vérifié sa validité fondamentale.
    Si l'URL est malformée ou incomplète, l'analyse n'est pas effectuée.
    """
    url = url.strip()

    # 1. Validation du format (permet les URLs sans protocole en ajoutant temporairement https://)
    test_url = url if url.startswith(('http://', 'https://')) else 'https://' + url
    if not validators.url(test_url):
        return {
            "url": url,
            "valid": False,
            "risk": "NEUTRE",
            "score": 0,
            "reason": ["URL invalide. Veuillez entrer un lien correct."],
            "checks": {}
        }

    # 2. Vérification de l'extension via tldextract
    extracted = tldextract.extract(test_url)
    # On accepte si extension présente OU si c'est une adresse IP valide
    if not extracted.suffix and not validators.ipv4(extracted.domain):
        return {
            "url": url,
            "valid": False,
            "risk": "NEUTRE",
            "score": 0,
            "reason": ["URL incomplète ou invalide (ex: domaine manquant)."],
            "checks": {}
        }

    # 3. L'URL est considérée comme analysable
    domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else extracted.domain
    result = {
        "url": url,
        "domain": domain,
        "valid": True,
        "score": 0,
        "checks": {},
        "reason": [],
        "risk": "FAIBLE"
    }

    fake_domains = {"mtn-gift.com","orange-gift.com","promo-mtn.com","free-money-mtn.com","om-money.net","omverify.net"}
    if domain in fake_domains:
        result["score"] += 50
        result["reason"].append("Domaine connu pour arnaques")

    suspicious_tokens = ["mtn","orange","om","money","gift","promo"]
    if any(tok in domain for tok in suspicious_tokens) and domain not in {"mtn.cm","orange.cm","nexttel.cm"}:
        result["score"] += 30
        result["reason"].append("Imitation probable d'un opérateur (typosquatting)")

    age = get_domain_age_days(domain)
    result["checks"]["domain_age_days"] = age
    if age is None:
        result["score"] += 10
        result["reason"].append("Impossible d'obtenir WHOIS")
    elif age < 30:
        result["score"] += 40
        result["reason"].append("Domaine très récent")
    elif age < 365:
        result["score"] += 10
        result["reason"].append("Domaine jeune")

    ssl_info = get_ssl_info(domain)
    result["checks"]["ssl_info"] = bool(ssl_info)
    if ssl_info is None:
        result["score"] += 10
        result["reason"].append("Impossible de récupérer le certificat SSL")
    else:
        if ssl_info.get("expires"):
            days_left = (ssl_info["expires"] - datetime.utcnow()).days
            result["checks"]["ssl_expires_in_days"] = days_left
            if days_left < 30:
                result["score"] += 15
                result["reason"].append(f"Certificat SSL expirant bientôt ({days_left} jours)")

    dns = analyze_dns(domain)
    ip = analyze_ip(domain)
    result["checks"]["dns"] = dns
    result["checks"]["ip"] = ip
    result["score"] += dns.get("score",0) + ip.get("score",0)
    result["reason"] += dns.get("warnings",[]) + ip.get("warnings",[])

    g = google_safe_browsing_check(url)
    result["checks"]["google_safe_browsing"] = g
    if g.get("google_status") == "dangerous":
        result["score"] += 60
        result["reason"].append("Signalé dangereux par Google Safe Browsing")

    if result["score"] >= 60:
        result["risk"] = "ÉLEVÉ"
    elif result["score"] >= 25:
        result["risk"] = "MOYEN"
    else:
        result["risk"] = "FAIBLE"

    return result
