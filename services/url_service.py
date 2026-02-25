"""
url_service.py — ANAP-CM
Service d'analyse d'URL : détection de phishing, résilience totale.
"""
import os
import re
import asyncio
import socket
import base64
import sqlalchemy
import validators
import tldextract
import whois
import httpx

from datetime import datetime
from typing import Dict, Any, Optional

from sqlalchemy import create_engine, text
from playwright.async_api import async_playwright

# Importations internes
from services.dns_service import analyze_dns
from services.ip_service import analyze_ip
from utils.logger import logger

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────
SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY")
ABUSEIPDB_API_KEY     = os.getenv("ABUSEIPDB_API_KEY")
WOT_API_KEY           = os.getenv("WOT_API_KEY")
DATABASE_URL          = os.getenv("DATABASE_URL")
VT_API_KEY            = os.getenv("VT_API_KEY")
IPQS_API_KEY          = os.getenv("IPQS_API_KEY")
PHISHTANK_API_KEY     = os.getenv("PHISHTANK_API_KEY")

# ─────────────────────────────────────────────
# HEURISTIQUES ANTI-PHISHING ZERO-DAY
# ─────────────────────────────────────────────
_HEURISTIC_KEYWORDS = {
    "orange", "money", "momo", "mtn", "login", "secure",
    "atps", "transfert", "compte", "confirmation", "verify",
    "update", "accès", "paiement", "moov"
}
_FREE_HOSTING_DOMAINS = {
    "web.app", "firebaseapp.com", "netlify.app", "pages.dev",
    "000webhostapp.com", "glitch.me", "github.io", "vercel.app",
    "onrender.com", "railway.app", "linktree.ee", "linktr.ee",
    "carrd.co", "webflow.io"
}

# ─────────────────────────────────────────────
# FALLBACKS GEMINI (quota 429 / timeout)
# ─────────────────────────────────────────────
_GEMINI_FALLBACKS = {
    "CRITIQUE": (
        "🚨 LIEN EXTRÊMEMENT DANGEREUX : Ce lien a été identifié comme une tentative de phishing "
        "ou de fraude. Ne cliquez pas et signalez-le immédiatement à l'ANTIC."
    ),
    "ÉLEVÉ": (
        "⚠️ LIEN SUSPECT : Cette URL présente de sérieux signaux de danger. "
        "Évitez de la visiter et restez vigilant."
    ),
    "MOYEN": (
        "⚠️ LIEN DOUTEUX : Des anomalies ont été détectées sur cette URL. "
        "Procédez avec prudence si vous devez l'ouvrir."
    ),
    "FAIBLE": (
        "✅ LIEN APPAREMMENT SÛR : Aucune anomalie majeure détectée. "
        "Restez toujours vigilant en ligne."
    ),
}

def get_gemini_fallback(risk_level: str) -> str:
    """Retourne un verdict de secours textuel quand Gemini est indisponible (429 / timeout)."""
    return _GEMINI_FALLBACKS.get(risk_level, _GEMINI_FALLBACKS["FAIBLE"])

# ─────────────────────────────────────────────
# CONNECTIVITÉ RÉSEAU
# ─────────────────────────────────────────────
def check_internet(host: str = "8.8.8.8", port: int = 53, timeout: int = 3) -> bool:
    """Vérifie si la machine a accès à Internet via un test DNS rapide."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.close()
        return True
    except OSError:
        return False

# ─────────────────────────────────────────────
# IA VISUELLE (ResNet50 — chargement paresseux)
# ─────────────────────────────────────────────
model_resnet = None

async def visual_sandboxing(screenshot_path: str, reference_path: str = None) -> float:
    """Compare via similarité cosinus ResNet50 (lazy-loaded)."""
    global model_resnet
    if not reference_path or not os.path.exists(reference_path):
        return 0.0
    try:
        import torch
        import torchvision.models as models
        from torchvision.models import ResNet50_Weights
        import torchvision.transforms as transforms
        from PIL import Image

        if model_resnet is None:
            model_resnet = models.resnet50(weights=ResNet50_Weights.DEFAULT)
            model_resnet.eval()

        transform = transforms.Compose([
            transforms.Resize(256),
            transforms.CenterCrop(224),
            transforms.ToTensor(),
            transforms.Normalize(mean=[0.485, 0.456, 0.406], std=[0.229, 0.224, 0.225]),
        ])
        img_tensor = transform(Image.open(screenshot_path).convert("RGB")).unsqueeze(0)
        ref_tensor = transform(Image.open(reference_path).convert("RGB")).unsqueeze(0)

        with torch.no_grad():
            sim = torch.nn.functional.cosine_similarity(
                model_resnet(img_tensor), model_resnet(ref_tensor)
            )
        return sim.item()
    except Exception as e:
        logger.error(f"Visual Sandboxing Error: {e}")
        return 0.0

# ─────────────────────────────────────────────
# RÉSOLUTION IP SÉCURISÉE
# ─────────────────────────────────────────────
async def get_ip_safely(domain: str) -> Optional[str]:
    """
    Résout l'IP sans crasher.
    Gère spécifiquement [Errno -2] (name or service not known).
    """
    try:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, socket.gethostbyname, domain)
    except socket.gaierror as e:
        # [Errno -2] : domaine inconnu / pas de résolution DNS → NON-bloquant
        logger.debug(f"DNS resolution failed for '{domain}': {e}")
        return None
    except OSError as e:
        logger.debug(f"Socket error for '{domain}': {e}")
        return None
    except Exception as e:
        logger.debug(f"get_ip_safely unexpected error for '{domain}': {e}")
        return None

# ─────────────────────────────────────────────
# SERVICES DE RÉPUTATION
# ─────────────────────────────────────────────

async def check_ip_quality_score(ip: Optional[str]) -> Dict[str, Any]:
    if not IPQS_API_KEY or not ip:
        return {"status": "skipped"}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(
                f"https://www.ipqualityscore.com/api/json/ip/{IPQS_API_KEY}/{ip}"
            )
            if r.status_code == 200:
                data = r.json()
                return {
                    "fraud_score": data.get("fraud_score", 0),
                    "vpn":         data.get("vpn", False),
                    "proxy":       data.get("proxy", False),
                }
    except (httpx.ConnectError, httpx.TimeoutException, OSError) as e:
        logger.debug(f"IPQS réseau indisponible ({type(e).__name__}): {e}")
    except Exception as e:
        logger.debug(f"IPQS API Error: {e}")
    return {"status": "unavailable"}


async def check_virustotal(url: str) -> Dict[str, Any]:
    """
    VirusTotal v3 avec Auto-Submit POST si 404.
    - Encodage Base64 URL-safe sans padding.
    - Sur 404 : POST de soumission immédiat + retry sur /analyses/{id}.
    - Gestion explicite des timeouts et [Errno -2].
    """
    if not VT_API_KEY:
        return {"status": "error", "reason": "VT API Key missing"}

    headers = {"x-apikey": VT_API_KEY}
    url_id  = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:

            # ── GET : URL déjà connue ? ──────────────────────────────────
            response = await client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers=headers
            )

            if response.status_code == 200:
                stats           = response.json()["data"]["attributes"]["last_analysis_stats"]
                malicious_count = stats.get("malicious", 0)
                return {
                    "status":          "success",
                    "malicious_count": malicious_count,
                    "is_dangerous":    malicious_count > 0,
                }

            # ── POST : URL inconnue (404) → soumission immédiate ─────────
            if response.status_code == 404:
                logger.info(f"VT 404 → soumission POST pour '{url}'")
                post_res = await client.post(
                    "https://www.virustotal.com/api/v3/urls",
                    headers={**headers, "Content-Type": "application/x-www-form-urlencoded"},
                    content=f"url={url}".encode()
                )
                if post_res.status_code in (200, 201):
                    # Récupère l'ID de l'analyse en cours
                    analysis_id = (
                        post_res.json()
                        .get("data", {})
                        .get("id", url_id)
                    )
                    # Attente courte (VT traite en arrière-plan)
                    await asyncio.sleep(3)
                    retry = await client.get(
                        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                        headers=headers
                    )
                    if retry.status_code == 200:
                        stats = (
                            retry.json()
                            .get("data", {})
                            .get("attributes", {})
                            .get("stats", {})
                        )
                        malicious_count = stats.get("malicious", 0)
                        return {
                            "status":          "submitted_and_analyzed",
                            "malicious_count": malicious_count,
                            "is_dangerous":    malicious_count > 0,
                        }
                    # Analyse encore en cours
                    return {"status": "submitted_pending", "is_dangerous": False}

                logger.warning(f"VT POST échoué: HTTP {post_res.status_code}")
                return {"status": "error", "reason": f"VT POST HTTP {post_res.status_code}"}

            return {"status": "error", "reason": f"HTTP {response.status_code}"}

    except (httpx.ConnectError, socket.gaierror, OSError) as e:
        # [Errno -2] ou tout problème réseau → indisponible, NON-bloquant
        logger.warning(f"VT réseau indisponible ({type(e).__name__}): {e}")
        return {"status": "unavailable", "is_dangerous": False}
    except httpx.TimeoutException:
        logger.warning("VT timeout — service marqué indisponible")
        return {"status": "timeout", "is_dangerous": False}
    except Exception as e:
        logger.debug(f"VT API Error inattendu: {e}")
        return {"status": "error", "reason": str(e), "is_dangerous": False}


async def check_abuse_ip(ip: Optional[str]) -> Dict[str, Any]:
    if not ABUSEIPDB_API_KEY or not ip:
        return {"status": "skipped"}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": "90"}
            )
            if response.status_code == 200:
                data = response.json()["data"]
                return {"status": "success", "abuse_score": data.get("abuseConfidenceScore", 0)}
            return {"status": "error"}
    except (httpx.ConnectError, httpx.TimeoutException, OSError) as e:
        logger.debug(f"AbuseIPDB indisponible ({type(e).__name__}): {e}")
        return {"status": "unavailable"}
    except Exception as e:
        logger.debug(f"AbuseIPDB Error: {e}")
        return {"status": "error"}


async def check_community_blacklists(url: str) -> Dict[str, bool]:
    results = {"phishtank": False, "urlhaus": False}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # URLhaus
            try:
                r_uh = await client.post(
                    "https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}
                )
                if r_uh.status_code == 200 and r_uh.json().get("query_status") == "ok":
                    results["urlhaus"] = True
            except Exception:
                pass

            # PhishTank
            try:
                payload = {"url": url, "format": "json"}
                if PHISHTANK_API_KEY:
                    payload["app_key"] = PHISHTANK_API_KEY
                r_pt = await client.post(
                    "https://checkurl.phishtank.com/checkurl/", data=payload
                )
                if r_pt.status_code == 200:
                    results["phishtank"] = (
                        r_pt.json().get("results", {}).get("in_database", False)
                    )
            except Exception:
                pass
    except Exception as e:
        logger.debug(f"Community blacklists error: {e}")
    return results


def get_domain_age_days(domain: str) -> Optional[int]:
    try:
        w  = whois.whois(domain)
        cd = w.creation_date
        if isinstance(cd, list): cd = cd[0]
        if not cd: return None
        return (datetime.utcnow() - cd).days
    except Exception:
        return None


async def google_safe_browsing_check(url: str) -> Dict[str, Any]:
    """Google Safe Browsing v4 — 100% async, robuste."""
    if not SAFE_BROWSING_API_KEY:
        return {"google_status": "error", "reason": "GSB API Key missing"}

    body = {
        "client": {"clientId": "ANAP-CM", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes":      ["MALWARE", "SOCIAL_ENGINEERING",
                                 "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes":    ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries":    [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find"
                f"?key={SAFE_BROWSING_API_KEY}",
                json=body,
                headers={"Content-Type": "application/json"},
            )
            if r.status_code != 200:
                logger.warning(f"GSB HTTP {r.status_code}: {r.text[:200]}")
                return {"google_status": "error", "reason": f"HTTP {r.status_code}"}
            return (
                {"google_status": "dangerous"}
                if "matches" in r.json()
                else {"google_status": "safe"}
            )
    except (httpx.ConnectError, httpx.TimeoutException, OSError) as e:
        logger.debug(f"GSB réseau indisponible ({type(e).__name__}): {e}")
        return {"google_status": "unavailable"}
    except Exception as e:
        logger.debug(f"GSB API Error: {e}")
        return {"google_status": "error", "reason": str(e)}


# ─────────────────────────────────────────────
# HEURISTIQUE ANTI-PHISHING ZERO-DAY
# ─────────────────────────────────────────────
def check_heuristic_phishing(url: str, domain: str) -> Dict[str, Any]:
    """
    Détecte les mots-clés financiers/sensibles sur des domaines d'hébergement gratuit.
    Si match → score forcé à 95 / risque CRITIQUE.
    """
    url_lower    = url.lower()
    domain_lower = domain.lower()

    is_free_host = any(domain_lower.endswith(fh) for fh in _FREE_HOSTING_DOMAINS)
    if not is_free_host:
        return {"heuristic_phishing": False}

    matched = [kw for kw in _HEURISTIC_KEYWORDS if kw in url_lower]
    if matched:
        return {
            "heuristic_phishing": True,
            "matched_keywords":   matched,
            "hosting_domain":     domain,
            "force_score":        95,          # Forcé directement au niveau CRITIQUE
            "evidence": (
                f"🚨 Mots-clés financiers [{', '.join(matched)}] "
                f"détectés sur un hébergement gratuit ({domain}) — "
                "Phishing Zero-Day probable"
            ),
        }
    return {"heuristic_phishing": False}


# ─────────────────────────────────────────────
# BASE DE DONNÉES LOCALE — ULTRA-RÉSILIENTE
# ─────────────────────────────────────────────
def check_local_intelligence_cm(domain: str, url: str) -> Dict[str, Any]:
    """
    Requête dans la BDD locale ANAP-CM.
    - Timeout de connexion court (3 s).
    - Try/except complet : aucun crash si PostgreSQL est éteint.
    - dispose() garanti via finally.
    """
    if not DATABASE_URL:
        return {"local_status": "skipped"}

    engine = None
    try:
        engine = create_engine(
            DATABASE_URL,
            connect_args={"connect_timeout": 3},
            pool_pre_ping=True,
        )
        with engine.connect() as conn:
            result = conn.execute(
                text("SELECT type FROM scams WHERE url = :u OR url LIKE :d"),
                {"u": url, "d": f"%{domain}%"}
            ).fetchone()
            if result:
                return {
                    "local_status": "blacklisted",
                    "risk_level":   "CRITIQUE",
                    "description":  f"Signalé comme {result[0]}",
                }
            return {"local_status": "clean"}

    except sqlalchemy.exc.OperationalError as e:
        # PostgreSQL éteint, port fermé, timeout → NON-bloquant
        logger.warning(f"BDD locale inaccessible (OperationalError) — service ignoré : {e}")
        return {"local_status": "db_unavailable"}
    except sqlalchemy.exc.DatabaseError as e:
        logger.warning(f"BDD locale erreur SQL : {e}")
        return {"local_status": "db_error"}
    except Exception as e:
        logger.warning(f"BDD locale erreur inattendue : {e}")
        return {"local_status": "error"}
    finally:
        if engine:
            try:
                engine.dispose()
            except Exception:
                pass


async def get_crowdsourcing_score(domain: str) -> Dict[str, Any]:
    if not WOT_API_KEY:
        return {"reputation_score": 100}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(
                f"https://api.mywot.com/0.4/public_link_json2"
                f"?hosts={domain}/&key={WOT_API_KEY}"
            )
            if r.status_code == 200:
                score = r.json().get(domain, {}).get("0", [100])[0]
                return {"reputation_score": score}
    except Exception:
        pass
    return {"reputation_score": 100}


# ─────────────────────────────────────────────
# DÉSANONYMISATION (Playwright)
# ─────────────────────────────────────────────
async def radical_unshorten(url: str) -> Dict[str, str]:
    async with async_playwright() as p:
        try:
            browser = await p.chromium.launch(headless=True)
            page    = await browser.new_page()
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=12000)
            except Exception:
                pass  # On garde l'URL courante même si le goto échoue

            final_url = page.url
            extracted = tldextract.extract(final_url)
            scr_path  = f"temp/scans/{extracted.domain}.jpg"
            os.makedirs("temp/scans", exist_ok=True)
            await page.screenshot(path=scr_path, type="jpeg", quality=40)
            await browser.close()
            return {"status": "success", "final_url": final_url, "screenshot": scr_path}
        except Exception as e:
            return {"status": "error", "final_url": url, "reason": str(e)}


# ─────────────────────────────────────────────
# ANALYSE PRINCIPALE
# ─────────────────────────────────────────────
async def analyze_url(url: str) -> Dict[str, Any]:
    """
    Analyse complète d'une URL.
    Garanties de structure de retour :
      url, domain, score, risk, checks, reason, stats, breakdown, human_verdict
    """
    loop = asyncio.get_event_loop()

    # 0. Connectivité réseau (informatif)
    if not check_internet():
        logger.info("[INFO] Mode local activé (APIs distantes injoignables).")

    # 1. Validation syntaxique
    is_valid = validators.url(url) or bool(
        re.match(r"^https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(/.*)?$", url)
    )
    if not is_valid:
        return {
            "url":          url,
            "domain":       "",
            "valid":        False,
            "risk":         "CRITIQUE",
            "score":        100,
            "reason":       ["URL invalide ou malformée"],
            "checks":       {},
            "stats":        {"Reputation": 0, "Technical": 100, "Visual": 0, "Local": 0},
            "breakdown":    {"Reputation": 0, "Technical": 100, "Visual": 0, "Local": 0},
            "human_verdict": get_gemini_fallback("CRITIQUE"),
        }

    # 2. Désanonymisation Radicale (Playwright)
    try:
        unshorten_res = await radical_unshorten(url)
    except Exception as e:
        logger.warning(f"radical_unshorten ignoré : {e}")
        unshorten_res = {"status": "error", "final_url": url}

    target_url      = unshorten_res.get("final_url", url)
    screenshot_path = unshorten_res.get("screenshot")
    extracted       = tldextract.extract(target_url)
    domain          = f"{extracted.domain}.{extracted.suffix}"

    # Résolution IP (robuste [Errno -2])
    ip = await get_ip_safely(domain)

    # Structure de retour garantie
    result = {
        "url":          target_url,
        "domain":       domain,
        "score":        0,
        "checks":       {},
        "reason":       [],
        "risk":         "FAIBLE",
        "stats":        {},
        "breakdown":    {},
        "human_verdict": "",
    }
    breakdown_scores = {"reputation": 0, "technical": 0, "visual": 0, "local": 0}

    # 3. Exécution Parallèle (asyncio.gather)
    tasks = [
        check_virustotal(target_url),                                              # 0
        check_ip_quality_score(ip),                                                # 1
        check_abuse_ip(ip),                                                        # 2
        check_community_blacklists(target_url),                                    # 3
        get_crowdsourcing_score(domain),                                           # 4
        google_safe_browsing_check(target_url),                                    # 5
        loop.run_in_executor(None, check_local_intelligence_cm, domain, target_url),  # 6
        loop.run_in_executor(None, get_domain_age_days, domain),                   # 7
        loop.run_in_executor(None, analyze_dns, domain),                           # 8
        loop.run_in_executor(None, analyze_ip, domain),                            # 9
        loop.run_in_executor(None, check_heuristic_phishing, target_url, domain), # 10
    ]
    (
        vt_res, ipqs_res, abuse_res, comm_res, wot_res,
        gsb_res, local_res, age, dns_res, ip_res, heuristic_res
    ) = await asyncio.gather(*tasks, return_exceptions=False)

    # ── Sauvegarde des résultats bruts ───────────────────────────────────
    result["checks"] = {
        "virustotal":  vt_res,
        "ipqs":        ipqs_res,
        "abuse":       abuse_res,
        "community":   comm_res,
        "wot":         wot_res,
        "google":      gsb_res,
        "local":       local_res,
        "dns":         dns_res,
        "ip_analysis": ip_res,
        "heuristic":   heuristic_res,
        "age": {
            "days":   age,
            "status": "new" if (age and age < 60) else "established",
        },
    }

    # ── HEURISTIQUE ZERO-DAY (priorité maximale) ─────────────────────────
    # Si match → score directement forcé à 95 + CRITIQUE (court-circuit)
    if heuristic_res.get("heuristic_phishing"):
        breakdown_scores["reputation"] = heuristic_res.get("force_score", 95)
        result["reason"].append(heuristic_res["evidence"])

    # ── AXE RÉPUTATION ───────────────────────────────────────────────────
    if vt_res.get("is_dangerous"):
        breakdown_scores["reputation"] = max(breakdown_scores["reputation"], 100)
        result["reason"].append(f"VirusTotal: {vt_res.get('malicious_count', '?')} alertes moteurs")
    if gsb_res.get("google_status") == "dangerous":
        breakdown_scores["reputation"] = max(breakdown_scores["reputation"], 80)
        result["reason"].append("Signalé par Google Safe Browsing")
    if comm_res.get("phishtank") or comm_res.get("urlhaus"):
        breakdown_scores["reputation"] = max(breakdown_scores["reputation"], 100)
        result["reason"].append("Présent dans une liste noire communautaire (PhishTank / URLhaus)")

    # ── AXE TECHNIQUE ────────────────────────────────────────────────────
    if dns_res and dns_res.get("score"):
        breakdown_scores["technical"] += dns_res["score"]
    if ip_res and ip_res.get("score"):
        breakdown_scores["technical"] += ip_res["score"]
    if ipqs_res.get("fraud_score", 0) > 80:
        breakdown_scores["technical"] += 50
        result["reason"].append("IP signalée à haut risque de fraude (IPQS)")
    if age is not None and age < 60:
        breakdown_scores["technical"] += 40
        result["reason"].append(f"Domaine très récent et suspect ({age} jours d'ancienneté)")
    elif age is None and not ip:
        breakdown_scores["technical"] += 60
        result["reason"].append("Domaine inexistant ou impossible à résoudre (DNS)")

    # ── AXE LOCAL ────────────────────────────────────────────────────────
    if local_res.get("local_status") == "blacklisted":
        breakdown_scores["local"] = 100
        result["reason"].append(f"Base Locale ANAP-CM : {local_res.get('description', 'Signalé')}")

    # ── IA VISUELLE ──────────────────────────────────────────────────────
    templates = ["templates/orange_money_cm.png", "templates/mtn_momo_cm.png"]
    if screenshot_path:
        for template in templates:
            if os.path.exists(template):
                sim = await visual_sandboxing(screenshot_path, template)
                if sim > 0.85 and domain not in {"orange.cm", "mtn.cm"}:
                    breakdown_scores["visual"] += 100
                    result["reason"].append("ALERTE : Imitation visuelle détectée (Phishing clonage)")

    # ── CALCUL DU SCORE FINAL ─────────────────────────────────────────────
    max_score   = max(breakdown_scores.values()) if any(breakdown_scores.values()) else 0
    total_acc   = sum(breakdown_scores.values())
    final_score = min(max(max_score, min(total_acc, 100)), 100)
    result["score"] = final_score

    # ── STATS POUR LE DIAGRAMME UI (clés stables) ────────────────────────
    result["stats"] = {
        "Reputation": min(breakdown_scores["reputation"], 100),
        "Technical":  min(breakdown_scores["technical"],  100),
        "Visual":     min(breakdown_scores["visual"],     100),
        "Local":      min(breakdown_scores["local"],      100),
    }
    result["breakdown"] = result["stats"]

    # ── VERDICT RISQUE ───────────────────────────────────────────────────
    if final_score >= 90:
        result["risk"] = "CRITIQUE"
    elif final_score >= 60:
        result["risk"] = "ÉLEVÉ"
    elif final_score >= 25:
        result["risk"] = "MOYEN"
    else:
        result["risk"] = "FAIBLE"

    # ── HUMAN VERDICT (fallback si Gemini indisponible) ──────────────────
    # La route injecte le vrai verdict Gemini après cet appel.
    # Si non remplacé (Gemini 429 / timeout), on place le fallback textuel ici.
    if not result.get("human_verdict"):
        result["human_verdict"] = get_gemini_fallback(result["risk"])

    return result