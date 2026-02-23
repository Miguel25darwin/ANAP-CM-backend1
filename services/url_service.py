import validators, tldextract, whois, socket, ssl, base64, httpx, requests, os, asyncio
import sqlalchemy
from datetime import datetime
from typing import Dict, Any
from sqlalchemy import create_engine, text
from playwright.async_api import async_playwright

# Importations internes
from services.dns_service import analyze_dns
from services.ip_service import analyze_ip
from utils.logger import logger

# --- CONFIGURATION ---
SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
WOT_API_KEY = os.getenv("WOT_API_KEY")
DATABASE_URL = os.getenv("DATABASE_URL")
VT_API_KEY = os.getenv("VT_API_KEY")
IPQS_API_KEY = os.getenv("IPQS_API_KEY")
PHISHTANK_API_KEY = os.getenv("PHISHTANK_API_KEY")

<<<<<<< HEAD
# torch et torchvision sont chargés de manière paresseuse
model_resnet = None
=======
# --- VÉRIFICATION CONNECTIVITÉ ---

def check_internet(host: str = "8.8.8.8", port: int = 53, timeout: int = 3) -> bool:
    """Vérifie si la machine a accès à Internet via un test DNS rapide."""
    try:
        socket.setdefaulttimeout(timeout)
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect((host, port))
        return True
    except OSError:
        return False

# --- INITIALISATION IA ---
model_resnet = models.resnet50(weights=ResNet50_Weights.DEFAULT)
model_resnet.eval()
>>>>>>> origin/main

# --- UTILITAIRES ---

async def get_ip_safely(domain: str) -> str | None:
    """Résout l'IP d'un domaine sans générer d'erreur bloquante."""
    try:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, socket.gethostbyname, domain)
    except:
        return None

# --- IA VISUELLE ---

async def visual_sandboxing(screenshot_path: str, reference_path: str = None) -> float:
    """Compare la capture d'écran avec un template ou analyse via ResNet (Lazy Loading)."""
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
        
        image = Image.open(screenshot_path).convert('RGB')
        ref_image = Image.open(reference_path).convert('RGB')
        
        img_tensor = transform(image).unsqueeze(0)
        ref_tensor = transform(ref_image).unsqueeze(0)

        with torch.no_grad():
            features_img = model_resnet(img_tensor)
            features_ref = model_resnet(ref_tensor)
        
        similarity = torch.nn.functional.cosine_similarity(features_img, features_ref)
        return similarity.item()
    except Exception as e:
        logger.error(f"Visual Sandboxing Error: {e}")
        return 0.0

# --- SERVICES DE RÉPUTATION (APIs) ---

async def check_ip_quality_score(ip: str | None) -> Dict[str, Any]:
    if not IPQS_API_KEY or not ip: return {"status": "skipped"}
    try:
        api_url = f"https://www.ipqualityscore.com/api/json/ip/{IPQS_API_KEY}/{ip}"
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(api_url)
            if r.status_code == 200:
                data = r.json()
                return {
                    "fraud_score": data.get("fraud_score", 0),
                    "vpn": data.get("vpn", False),
                    "proxy": data.get("proxy", False)
                }
    except Exception as e:
        logger.debug(f"IPQS API Error: {e}")
    return {"status": "error"}

async def check_virustotal(url: str) -> Dict[str, Any]:
    if not VT_API_KEY: return {"status": "error", "reason": "VT API Key missing"}
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(api_url, headers=headers)
            if response.status_code == 200:
                stats = response.json()["data"]["attributes"]["last_analysis_stats"]
                malicious_count = stats.get("malicious", 0)
                return {"status": "success", "malicious_count": malicious_count, "is_dangerous": malicious_count > 0}
            return {"status": "error", "reason": f"HTTP {response.status_code}"}
    except Exception as e:
        logger.debug(f"VT API Error: {e}")
        return {"status": "error"}

async def check_abuse_ip(ip: str | None) -> Dict[str, Any]:
    if not ABUSEIPDB_API_KEY or not ip: return {"status": "error"}
    try:
        api_url = "https://api.abuseipdb.com/api/v2/check"
        params = {"ipAddress": ip, "maxAgeInDays": "90"}
        headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(api_url, headers=headers, params=params)
            if response.status_code == 200:
                data = response.json()["data"]
                return {"status": "success", "abuse_score": data.get("abuseConfidenceScore", 0)}
            return {"status": "error"}
    except Exception as e:
        logger.debug(f"AbuseIPDB API Error: {e}")
        return {"status": "error"}

async def check_community_blacklists(url: str) -> Dict[str, bool]:
    results = {"phishtank": False, "urlhaus": False}
    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            r_uh = await client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url})
            if r_uh.status_code == 200 and r_uh.json().get("query_status") == "ok":
                results["urlhaus"] = True
        except: pass
        
        try:
            payload = {"url": url, "format": "json"}
            if PHISHTANK_API_KEY: payload["app_key"] = PHISHTANK_API_KEY
            r_pt = await client.post("https://checkurl.phishtank.com/checkurl/", data=payload)
            if r_pt.status_code == 200:
                pt_data = r_pt.json()
                results["phishtank"] = pt_data.get("results", {}).get("in_database", False)
        except: pass
    return results

def get_domain_age_days(domain: str):
    try:
        w = whois.whois(domain)
        cd = w.creation_date
        if isinstance(cd, list): cd = cd[0]
        if not cd: return None
        return (datetime.utcnow() - cd).days
    except: return None

def google_safe_browsing_check(url: str) -> Dict[str,Any]:
    if not SAFE_BROWSING_API_KEY: return {"google_status": "error"}
    api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={SAFE_BROWSING_API_KEY}"
    body = {
        "client": {"clientId": "ANAP-CM", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    try:
        r = requests.post(api_url, json=body, timeout=6)
        if r.status_code != 200: return {"google_status": "error"}
        return {"google_status": "dangerous"} if "matches" in r.json() else {"google_status": "safe"}
    except: return {"google_status": "error"}

def check_local_intelligence_cm(domain: str, url: str) -> Dict[str, Any]:
    if not DATABASE_URL: return {"local_status": "skipped"}
    try:
        engine = create_engine(DATABASE_URL)
        with engine.connect() as conn:
            query = text("SELECT type FROM scams WHERE url = :u OR url LIKE :d")
            result = conn.execute(query, {"u": url, "d": f"%{domain}%"}).fetchone()
            if result:
                return {"local_status": "blacklisted", "risk_level": "CRITIQUE", "description": f"Signalé comme {result[0]}"}
            return {"local_status": "clean"}
    except: return {"local_status": "error"}

async def get_crowdsourcing_score(domain: str) -> Dict[str, Any]:
    if not WOT_API_KEY: return {"reputation_score": 100}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(f"https://api.mywot.com/0.4/public_link_json2?hosts={domain}/&key={WOT_API_KEY}")
            if r.status_code == 200:
                score = r.json().get(domain, {}).get("0", [100])[0]
                return {"reputation_score": score}
    except: pass
    return {"reputation_score": 100}

# --- CORE LOGIC ---

async def radical_unshorten(url: str) -> Dict[str, str]:
    async with async_playwright() as p:
        try:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=12000)
            except: pass
            
            final_url = page.url
            extracted = tldextract.extract(final_url)
            screenshot_path = f"temp/scans/{extracted.domain}.jpg"
            os.makedirs("temp/scans", exist_ok=True)
            await page.screenshot(path=screenshot_path, type="jpeg", quality=40)
            await browser.close()
            return {"status": "success", "final_url": final_url, "screenshot": screenshot_path}
        except Exception as e:
            return {"status": "error", "final_url": url, "reason": str(e)}

async def analyze_url(url: str) -> Dict[str,Any]:
<<<<<<< HEAD
    loop = asyncio.get_event_loop()
    
    # 1. Validation
    import re
    is_valid = validators.url(url) or bool(re.match(r'^https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(/.*)?$', url))
    if not is_valid:
        return {"url": url, "valid": False, "risk": "CRITIQUE", "score": 100, "reason": ["URL invalide"]}

    # 2. Unshorten & Screenshot
    unshorten_res = await radical_unshorten(url)
=======
    # 0. Vérification connectivité réseau
    if not check_internet():
        logger.info("[INFO] Mode local activé (APIs distantes injoignables).")

    # 1. Validation de base
    if not validators.url(url):
        return {"url": url, "valid": False, "risk": "CRITIQUE", "score": 100, "reason": ["URL invalide"]}

    # 2. Désanonymisation Radicale (Playwright)
    try:
        unshorten_res = await radical_unshorten(url)
    except Exception as e:
        logger.warning(f"radical_unshorten ignoré (erreur réseau) : {e}")
        unshorten_res = {"status": "error", "final_url": url}
>>>>>>> origin/main
    target_url = unshorten_res["final_url"]
    screenshot_path = unshorten_res.get("screenshot")
    extracted = tldextract.extract(target_url)
    domain = f"{extracted.domain}.{extracted.suffix}"
    
    # Résolution IP immédiate
    ip = await get_ip_safely(domain)
    
    result = {"url": target_url, "domain": domain, "score": 0, "checks": {}, "reason": [], "risk": "FAIBLE"}

    # Sous-scores pour le diagramme UI
    breakdown_scores = {"reputation": 0, "technical": 0, "visual": 0, "local": 0}

    # 3. Exécution Parallèle
    tasks = [
        check_virustotal(target_url),
        check_ip_quality_score(ip),
        check_abuse_ip(ip),
        check_community_blacklists(target_url),
        get_crowdsourcing_score(domain),
        loop.run_in_executor(None, google_safe_browsing_check, target_url),
        loop.run_in_executor(None, check_local_intelligence_cm, domain, target_url),
        loop.run_in_executor(None, get_domain_age_days, domain),
        loop.run_in_executor(None, analyze_dns, domain),
        loop.run_in_executor(None, analyze_ip, domain)
    ]
    
    vt_res, ipqs_res, abuse_res, comm_res, wot_res, gsb_res, local_res, age, dns_res, ip_res = await asyncio.gather(*tasks)

    # 4. Scoring & Attribution aux catégories
    result["checks"] = {
        "virustotal": vt_res, "ipqs": ipqs_res, "abuse": abuse_res,
        "community": comm_res, "wot": wot_res, "google": gsb_res,
        "local": local_res, "dns": dns_res, "ip_analysis": ip_res,
        "age": {"days": age, "status": "new" if (age and age < 60) else "established"}
    }

    # REPUTATION Axe
    if vt_res.get("is_dangerous"):
        breakdown_scores["reputation"] += 100
        result["reason"].append(f"VirusTotal: {vt_res['malicious_count']} alertes")
    if gsb_res.get("google_status") == "dangerous":
        breakdown_scores["reputation"] += 80
        result["reason"].append("Signalé par Google Safe Browsing")
    if comm_res["phishtank"] or comm_res["urlhaus"]:
        breakdown_scores["reputation"] += 100
        result["reason"].append("Présent dans une liste noire communautaire")
    
    # TECHNICAL Axe
    if dns_res.get("score"): breakdown_scores["technical"] += dns_res["score"]
    if ip_res.get("score"): breakdown_scores["technical"] += ip_res["score"]
    if ipqs_res.get("fraud_score", 0) > 80:
        breakdown_scores["technical"] += 50
        result["reason"].append("IP à haut risque de fraude")
    if age and age < 60:
        breakdown_scores["technical"] += 40
        result["reason"].append(f"Domaine très suspect car trop récent ({age} jours)")
    elif not age and not ip:
        breakdown_scores["technical"] += 60
        result["reason"].append("Domaine inexistant ou impossible à résoudre")

    # LOCAL Axe
    if local_res.get("local_status") == "blacklisted":
        breakdown_scores["local"] += 100
        result["reason"].append(f"Base Locale: {local_res['description']}")

    # 5. IA Visuelle
    templates = ["templates/orange_money_cm.png", "templates/mtn_momo_cm.png"]
    if screenshot_path:
        for template in templates:
            if os.path.exists(template):
                sim = await visual_sandboxing(screenshot_path, template)
                if sim > 0.85 and domain not in {"orange.cm", "mtn.cm"}:
                    breakdown_scores["visual"] += 100
                    result["reason"].append("ALERTE : Imitation visuelle détectée (Phishing)")

    # Calcul du score final
    result["score"] = max(breakdown_scores.values()) if any(breakdown_scores.values()) else 0
    total_acc = sum(breakdown_scores.values())
    if total_acc > result["score"]:
        result["score"] = min(total_acc, 100) if result["score"] < 100 else result["score"]

    # BREAKDOWN POUR LE DIAGRAMME
    result["stats"] = {
        "Reputation": min(breakdown_scores["reputation"], 100),
        "Technical": min(breakdown_scores["technical"], 100),
        "Visual": min(breakdown_scores["visual"], 100),
        "Local": min(breakdown_scores["local"], 100)
    }
    result["breakdown"] = result["stats"]

    # 6. Verdict
    if result["score"] >= 90: result["risk"] = "CRITIQUE"
    elif result["score"] >= 60: result["risk"] = "ÉLEVÉ"
    elif result["score"] >= 25: result["risk"] = "MOYEN"
    
    return result