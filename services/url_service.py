import validators, tldextract, whois, socket, ssl, base64, httpx, requests, os
import sqlalchemy
import torch
import torchvision.models as models
from torchvision.models import ResNet50_Weights
import torchvision.transforms as transforms
from PIL import Image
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
PHISHTANK_API_KEY = os.getenv("PHISHTANK_API_KEY") # Ajouté pour PhishTank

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

# --- UTILITAIRES & IA ---

def preprocess_image(image_path):
    transform = transforms.Compose([
        transforms.Resize(256),
        transforms.CenterCrop(224),
        transforms.ToTensor(),
        transforms.Normalize(mean=[0.485, 0.456, 0.406], std=[0.229, 0.224, 0.225]),
    ])
    image = Image.open(image_path).convert('RGB')
    return transform(image).unsqueeze(0)

async def visual_sandboxing(screenshot_path: str, reference_path: str = None) -> float:
    """Compare la capture d'écran avec un template ou analyse via ResNet."""
    if not reference_path or not os.path.exists(reference_path):
        return 0.0 
    try:
        img_tensor = preprocess_image(screenshot_path)
        ref_tensor = preprocess_image(reference_path)
        with torch.no_grad():
            features_img = model_resnet(img_tensor)
            features_ref = model_resnet(ref_tensor)
        similarity = torch.nn.functional.cosine_similarity(features_img, features_ref)
        return similarity.item()
    except Exception as e:
        logger.error(f"Visual Sandboxing Error: {e}")
        return 0.0

# --- SERVICES DE RÉPUTATION (APIs) ---

async def check_ip_quality_score(domain: str) -> Dict[str, Any]:
    if not IPQS_API_KEY: return {"status": "skipped"}
    try:
        ip = socket.gethostbyname(domain)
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
        logger.error(f"IPQS Error: {e}")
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
        logger.error(f"VT API Error: {e}")
        return {"status": "error"}

async def check_abuse_ip(domain: str) -> Dict[str, Any]:
    if not ABUSEIPDB_API_KEY: return {"status": "error"}
    try:
        ip_address = socket.gethostbyname(domain)
        api_url = "https://api.abuseipdb.com/api/v2/check"
        params = {"ipAddress": ip_address, "maxAgeInDays": "90"}
        headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(api_url, headers=headers, params=params)
            if response.status_code == 200:
                data = response.json()["data"]
                return {"status": "success", "abuse_score": data.get("abuseConfidenceScore", 0)}
            return {"status": "error"}
    except Exception as e:
        logger.error(f"AbuseIPDB Error: {e}")
        return {"status": "error"}

async def check_community_blacklists(url: str) -> Dict[str, bool]:
    """Analyse PhishTank (via API) et URLhaus."""
    results = {"phishtank": False, "urlhaus": False}
    async with httpx.AsyncClient(timeout=10.0) as client:
        # Check URLhaus
        try:
            r_uh = await client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url})
            if r_uh.status_code == 200 and r_uh.json().get("query_status") == "ok":
                results["urlhaus"] = True
        except Exception: pass
        
        # Check PhishTank
        try:
            payload = {"url": url, "format": "json"}
            if PHISHTANK_API_KEY: payload["app_key"] = PHISHTANK_API_KEY
            r_pt = await client.post("https://checkurl.phishtank.com/checkurl/", data=payload)
            if r_pt.status_code == 200:
                pt_data = r_pt.json()
                results["phishtank"] = pt_data.get("results", {}).get("in_database", False)
        except Exception: pass
    return results

# --- ANALYSE TECHNIQUE (DNS, SSL, WHOIS) ---

def get_domain_age_days(domain: str):
    try:
        w = whois.whois(domain)
        cd = w.creation_date
        if isinstance(cd, list): cd = cd[0]
        if not cd: return None
        return (datetime.utcnow() - cd).days
    except Exception: return None

def get_ssl_info(domain: str):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not_after:
                    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    return {"expires": expires}
    except Exception: return None

def google_safe_browsing_check(url: str) -> Dict[str,Any]:
    if not SAFE_BROWSING_API_KEY: return {"google_status": "error"}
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
        data = r.json()
        return {"google_status": "dangerous"} if "matches" in data else {"google_status": "safe"}
    except Exception: return {"google_status": "error"}

def check_local_intelligence_cm(domain: str, url: str) -> Dict[str, Any]:
    if not DATABASE_URL: return {"local_status": "skipped"}
    try:
        engine = create_engine(DATABASE_URL)
        with engine.connect() as conn:
            query = text("SELECT risk_level, description FROM blacklist_urls WHERE domain = :d OR url = :u")
            result = conn.execute(query, {"d": domain, "u": url}).fetchone()
            if result:
                return {"local_status": "blacklisted", "risk_level": result[0], "description": result[1]}
            return {"local_status": "clean"}
    except Exception: return {"local_status": "error"}

async def get_crowdsourcing_score(domain: str) -> Dict[str, Any]:
    """Récupère le score WOT (0-100)."""
    if not WOT_API_KEY: return {"reputation_score": 100}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(f"https://api.mywot.com/0.4/public_link_json2?hosts={domain}/&key={WOT_API_KEY}")
            if r.status_code == 200:
                score = r.json().get(domain, {}).get("0", [100])[0]
                return {"reputation_score": score}
    except Exception: pass
    return {"reputation_score": 100}

# --- CORE LOGIC ---

async def radical_unshorten(url: str) -> Dict[str, str]:
    async with async_playwright() as p:
        try:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()
            await page.goto(url, wait_until="networkidle", timeout=30000)
            final_url = page.url
            # Sauvegarde du screenshot pour Visual Sandboxing
            extracted = tldextract.extract(final_url)
            screenshot_path = f"temp/scans/{extracted.domain}.png"
            os.makedirs("temp/scans", exist_ok=True)
            await page.screenshot(path=screenshot_path)
            await browser.close()
            return {"status": "success", "final_url": final_url, "screenshot": screenshot_path}
        except Exception as e:
            return {"status": "error", "final_url": url, "reason": str(e)}

async def analyze_url(url: str) -> Dict[str,Any]:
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
    target_url = unshorten_res["final_url"]
    screenshot_path = unshorten_res.get("screenshot")

    extracted = tldextract.extract(target_url)
    domain = f"{extracted.domain}.{extracted.suffix}"
    result = {"url": target_url, "domain": domain, "score": 0, "checks": {}, "reason": [], "risk": "FAIBLE"}

    # 3. Analyse Comportementale & Visuelle
    templates = ["templates/orange_money_cm.png", "templates/mtn_momo_cm.png"]
    if screenshot_path:
        for template in templates:
            if os.path.exists(template):
                sim = await visual_sandboxing(screenshot_path, template)
                if sim > 0.85 and domain not in {"orange.cm", "mtn.cm"}:
                    result["score"] += 100
                    result["reason"].append("ALERTE : Imitation visuelle détectée (ResNet)")

    # 4. Checks APIs Mondiales
    vt = await check_virustotal(target_url)
    result["checks"]["virustotal"] = vt
    if vt.get("is_dangerous"):
        result["score"] += 100
        result["reason"].append(f"Détecté malveillant par {vt['malicious_count']} moteurs (VirusTotal)")

    ipqs = await check_ip_quality_score(domain)
    result["checks"]["ipqs"] = ipqs
    if ipqs.get("fraud_score", 0) > 80:
        result["score"] += 50
        result["reason"].append("IP connue pour fraude bancaire (IPQS)")

    abuse = await check_abuse_ip(domain)
    result["checks"]["abuse"] = abuse
    if abuse.get("abuse_score", 0) > 50:
        result["score"] += 30
        result["reason"].append("Hébergeur à haut risque (AbuseIPDB)")

    community = await check_community_blacklists(target_url)
    result["checks"]["community"] = community
    if community["phishtank"] or community["urlhaus"]:
        result["score"] += 100
        result["reason"].append("Listé dans PhishTank ou URLhaus")

    # 5. Intelligence Locale & Crowdsourcing
    local = check_local_intelligence_cm(domain, target_url)
    result["checks"]["local"] = local
    if local.get("local_status") == "blacklisted":
        result["score"] += 80
        result["reason"].append(f"Base Locale ANAP-CM : {local['description']}")

    wot = await get_crowdsourcing_score(domain)
    result["checks"]["wot"] = wot
    if wot.get("reputation_score", 100) < 40:
        result["score"] += 50
        result["reason"].append("Mauvaise réputation communautaire (WOT)")

    # 6. Checks Techniques (Age, SSL, Google, DNS/IP Service)
    result["checks"]["dns"] = analyze_dns(domain)
    result["checks"]["ip_analysis"] = analyze_ip(domain)
    
    age = get_domain_age_days(domain)
    if age and age < 30:
        result["score"] += 40
        result["reason"].append("Domaine très récent (moins de 30 jours)")

    gsb = google_safe_browsing_check(target_url)
    if gsb.get("google_status") == "dangerous":
        result["score"] += 60
        result["reason"].append("Signalé par Google Safe Browsing")

    # 7. Verdict Final
    if result["score"] >= 100: result["risk"] = "CRITIQUE - BLOCAGE"
    elif result["score"] >= 60: result["risk"] = "ÉLEVÉ"
    elif result["score"] >= 25: result["risk"] = "MOYEN"
    
    return result