import regex as re
import phonenumbers
import torch
import pytesseract
import logging
from PIL import Image
from fuzzywuzzy import fuzz
from langdetect import detect, DetectorFactory
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from typing import Dict, Any, List
from .url_service import analyze_url, check_internet

DetectorFactory.seed = 0
logger = logging.getLogger(__name__)

<<<<<<< HEAD
WEIGHTS = {
    "has_link": 25,
=======
# --- CONFIGURATION DES POIDS (L'ADN DE LA DÉTECTION) ---
WEIGHTS = {
    "has_link": 25,
    "money_pattern": 20,
    "urgent_word": 20,
    "scam_word": 20,
    "mobile_money_token": 25,
>>>>>>> origin/main
    "short_code_sender": 25,
    "spoofed_number": 35,
    "link_url_bad": 60,
    "link_url_medium": 30,
    "ai_scam_detected": 55,
    "fuzzy_brand_usurpation": 45
}

LOCAL_BRANDS = ["Orange Money", "MTN MoMo", "Express Union", "Camtel", "Campost", "Afriland"]
URGENT_TOKENS = ["urgent", "bloqué", "suspendu", "minutes", "immédiatement"]
FINANCIAL_TOKENS = ["confirmez", "identité", "compte", "accès", "sécurisé"]
MONEY_PAT = re.compile(r"(?:(?:fcfa|fc|xaf|\bfrs\b)|\b\d{3,}(?:,\d{3})*(?:\.\d+)?\b)", re.IGNORECASE)

# --- INITIALISATION DU CERVEAU NLP (RoBERTa) ---
# Modèle ultra-léger et public (pas de token requis)
MODEL_NAME = "mrm8488/bert-tiny-finetuned-sms-spam-detection"
try:
    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME)
    logger.info("Cerveau RoBERTa chargé avec succès.")
except Exception as e:
    logger.warning(f"Mode dégradé : RoBERTa non chargé ({e}).")
    tokenizer, model = None, None

def normalize_text(text: str) -> str:
    """ Neutralise les ruses visuelles (0r@nge -> orange) """
    if not text: return ""
    text = text.lower()
    replacements = {'0': 'o', '@': 'a', '1': 'i', '3': 'e', '5': 's', '$': 's', '!': 'i'}
    for char, rep in replacements.items():
        text = text.replace(char, rep)
    return re.sub(r'[^a-z0-9\s]', '', text)

def check_fuzzy_brands(text: str) -> List[str]:
    """ Détection de l'usurpation de marque par similarité """
    findings = []
    normalized_msg = normalize_text(text)
    words = normalized_msg.split()
    for brand in LOCAL_BRANDS:
        brand_norm = normalize_text(brand)
        if brand_norm in normalized_msg: # Détection directe
            findings.append(brand)
            continue
        for word in words: # Détection par approximation
            if fuzz.ratio(word, brand_norm) > 85:
                findings.append(brand)
    return list(set(findings))

def classify_sender_number(sender: str) -> Dict[str, Any]:
    """ Analyse l'identité de l'expéditeur (GSM Tracking) """
    try:
        if re.search(r'[a-zA-Z]', sender):
            return {"type": "alphatag", "normalized": sender, "is_mobile": False}
            
        parsed = phonenumbers.parse(sender, "CM")
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        raw = re.sub(r"\D", "", sender)
        
        if len(raw) <= 5:
            return {"type": "shortcode", "normalized": raw, "is_mobile": False}
        return {"type": "mobile", "normalized": e164, "is_mobile": True}
    except Exception:
        return {"type": "unknown", "normalized": sender, "is_mobile": False}

<<<<<<< HEAD
def extract_links(text: str):
    links = re.findall(r"https?://[^\s]+", text, flags=re.IGNORECASE)
    bare = re.findall(r"\b(?:www\.)[^\s]+\b", text, flags=re.IGNORECASE)
    return links + bare

def detect_homoglyphs(text: str) -> bool:
    return any(ord(c) > 127 for c in text)

async def analyze_sms_advanced(sender: str, text: str) -> Dict[str,Any]:
    text_lower = (text or "").lower()
    report = {"sms": text, "sender_raw": sender, "sender": None, "language": None, "links": [], "evidence": [], "score": 0, "risk":"FAIBLE"}

    sender_info = classify_sender_number(sender) if sender else {"type":"unknown","normalized":None,"is_mobile":False}
    report["sender"] = sender_info

    if sender_info["type"] == "shortcode":
        report["score"] += WEIGHTS["short_code_sender"]
        report["evidence"].append("Expéditeur short code détecté.")

    try:
        lang = detect(text) if len(text.strip()) > 3 else "unknown"
    except:
        lang = "unknown"
    report["language"] = lang

    links = extract_links(text)
    report["links"] = links

    if links:
        report["score"] += WEIGHTS["has_link"]
        report["evidence"].append("Lien détecté dans le message")

    for link in links:
        try:
            url_result = await analyze_url(link)
        except Exception:
            url_result = {"risk":"UNKNOWN"}
        report.setdefault("url_checks",[]).append({link: url_result})
        risk = url_result.get("risk","").upper()
        if any(keyword in risk for keyword in ["ÉLEVÉ", "ELEVÉ", "CRITIQUE", "DANGER"]):
            report["score"] += WEIGHTS["link_url_bad"]; report["evidence"].append(f"Lien dangereux: {link}")
        elif "MOYEN" in risk:
            report["score"] += WEIGHTS["link_url_medium"]; report["evidence"].append(f"Lien suspect: {link}")

    if detect_homoglyphs(text):
        report["score"] += 10; report["evidence"].append("Caractères non ASCII / homoglyphes")

    if sender_info["type"] == "mobile" and sender_info.get("normalized"):
        if not sender_info["normalized"].startswith("+237"):
            report["score"] += WEIGHTS["spoofed_number"]; report["evidence"].append("Numéro non-Cameroun (possible spoofing)")

    risk = map_risk(report["score"])
    report["risk_level"] = risk["level"]
    report["risk_label"] = risk["label"]

    return report

=======
>>>>>>> origin/main
def map_risk(score: int) -> dict:
    if score >= 80:
        return {"level": "CRITIQUE", "label": "SMS FRAUDULEUX CONFIRMÉ"}
    elif score >= 55:
        return {"level": "ÉLEVÉ", "label": "Probable arnaque"}
    elif score >= 35:
        return {"level": "MOYEN", "label": "SMS suspect"}
    else:
        return {"level": "FAIBLE", "label": "Risque faible"}

<<<<<<< HEAD
async def analyze_sms(data: dict):
    sender = data.get("sender", "")
    text = data.get("text", "")
    return await analyze_sms_advanced(sender, text)
=======
# --- FONCTION PRINCIPALE (ASYNCHRONE) ---
async def analyze_sms_advanced(sender: str, text: str, image_path: str = None) -> Dict[str, Any]:
    """ ANALYSE MULTIMODALE ANAP-CM """

    # 0. Vérification connectivité réseau
    if not check_internet():
        logger.info("[INFO] Mode local activé (APIs distantes injoignables).")

    # 1. OCR (Vision Artificielle)
    if image_path:
        try:
            image_text = pytesseract.image_to_string(Image.open(image_path), lang='fra')
            text = (text or "") + " " + image_text
        except Exception as e:
            logger.error(f"Erreur OCR : {e}")

    text_lower = normalize_text(text)  # Base normalisée unifiée pour fuzz ET re
    report = {
        "sms": text,
        "evidence": [],
        "score": 0,
        "risk_level": "FAIBLE",
        "analysis_type": "PURE_100_DETECTION"
    }

    # 1b. Détection de langue (langdetect)
    try:
        lang = detect(text) if text else "unknown"
        report["detected_lang"] = lang
        # Un SMS en cyrillique, chinois ou arabe sur un numéro camerounais est suspect
        if lang not in ("fr", "en", "ff", "unknown"):
            report["score"] += WEIGHTS["scam_word"]
            report["evidence"].append(f"Langue suspecte détectée : '{lang}' (attendu : fr/en)")
    except Exception as e:
        logger.warning(f"Langdetect ignoré : {e}")
        report["detected_lang"] = "unknown"

    # 2. Analyse de l'Expéditeur & Spoofing
    sender_info = classify_sender_number(sender)
    report["sender"] = sender_info
    
    if sender_info["type"] in ["shortcode", "alphatag"]:
        report["score"] += WEIGHTS["short_code_sender"]
        report["evidence"].append(f"Expéditeur spécial détecté: {sender_info['type']}")

    if sender_info["type"] == "mobile" and not str(sender_info["normalized"]).startswith("+237"):
        report["score"] += WEIGHTS["spoofed_number"]
        report["evidence"].append("Origine hors Cameroun (Suspicion de Spoofing)")

    # 3. Fuzzy Matching (Usurpation de marques camerounaises)
    try:
        usurped_brands = check_fuzzy_brands(text)
        if usurped_brands:
            report["score"] += WEIGHTS["fuzzy_brand_usurpation"]
            report["evidence"].append(f"Usurpation potentielle de marque : {', '.join(usurped_brands)}")
    except Exception as e:
        logger.warning(f"Fuzzy Matching ignoré (erreur) : {e}")
    print(f"DEBUG: Score après Fuzzy: {report['score']}")

    # 4. Intelligence Sémantique (RoBERTa)
    try:
        if model and tokenizer and text:
            inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
            with torch.no_grad():
                outputs = model(**inputs)
                probs = torch.nn.functional.softmax(outputs.logits, dim=-1)
                # Si la classe malveillante (index 1) est dominante
                if probs[0][1] > 0.60:  # Seuil abaissé à 0.60 pour plus de sensibilité
                    report["score"] += WEIGHTS["ai_scam_detected"]
                    report["evidence"].append("IA RoBERTa : Intention frauduleuse détectée")
    except Exception as e:
        logger.warning(f"RoBERTa ignoré (erreur) : {e}")
    print(f"DEBUG: Score après RoBERTa: {report['score']}")

    # 5. Détection locale par tokens (fallback hors-ligne)
    for token in URGENT_TOKENS:
        if token in text_lower:
            report["score"] += WEIGHTS["urgent_word"]
            report["evidence"].append(f"Token d'urgence détecté : '{token}'")
            break  # Un seul ajout de poids par catégorie
    for token in FINANCIAL_TOKENS:
        if token in text_lower:
            report["score"] += WEIGHTS["money_pattern"]
            report["evidence"].append(f"Token financier détecté : '{token}'")
            break  # Un seul ajout de poids par catégorie

    # 6. Heuristiques & Analyse de Liens (Asynchrone)
    links = re.findall(r"https?://[^\s]+", text, flags=re.IGNORECASE)
    if links:
        report["score"] += WEIGHTS["has_link"]
        for link in links:
            try:
                url_res = await analyze_url(link)  # ATTENTE ASYNCHRONE
                if url_res.get("risk", "").upper() in ["DANGEREUX", "ÉLEVÉ", "CRITIQUE", "CRITIQUE - BLOCAGE"]:
                    report["score"] += WEIGHTS["link_url_bad"]
                    report["evidence"].append(f"Lien critique détecté : {link}")
            except Exception as e:
                logger.warning(f"analyze_url ignoré pour '{link}' (erreur) : {e}")
                report["evidence"].append(f"Lien présent mais non analysable : {link}")

    if MONEY_PAT.search(text):
        report["score"] += WEIGHTS["money_pattern"]
        report["evidence"].append("Pattern financier détecté (XAF/FCFA)")

    # Finalisation
    risk = map_risk(report["score"])
    report.update({
        "risk_level": risk["level"],
        "risk_label": risk["label"],
        "final_score": min(report["score"], 100)
    })

    return report

async def analyze_sms(data: dict):
    """ Interface pour le router FastAPI """
    return await analyze_sms_advanced(
        sender=data.get("sender", ""), 
        text=data.get("text", ""),
        image_path=data.get("image_path")
    )
>>>>>>> origin/main
