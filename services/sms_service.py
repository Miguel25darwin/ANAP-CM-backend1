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

# --- CONFIGURATION DES TOKENS ET PATTERNS (Cameroun Context) ---
MONEY_PAT = re.compile(r"(?:(?:fcfa|fc|xaf|\bfrs\b)|\b\d{3,}(?:,\d{3})*(?:\.\d+)?\b)", re.IGNORECASE)
URGENT_TOKENS = ["urgent", "immédiat", "maintenant", "votre compte sera bloqué", "dernière chance", "action requise", "expir", "suspendu", "minutes"]
SCAM_TOKENS = ["gagn","félicit","lotteri","prix","récompense","cliquez","lien","code","pin","payer","frais","verification","vérification"]
MOBILEMONEY_TOKENS = ["orange money","om","om-money","mobile money","mtn","mtn momo", "momo"]
FINANCIAL_TOKENS = ["confirmez", "identité", "compte", "accès", "sécurisé"]
LOCAL_BRANDS = ["Orange Money", "MTN MoMo", "Express Union", "Camtel", "Campost", "Afriland"]

WEIGHTS = {
    "has_link": 25,
    "money_pattern": 20,
    "urgent_word": 15,
    "scam_word": 10,
    "mobile_money_token": 18,
    "short_code_sender": 25,
    "spoofed_number": 35,
    "link_url_bad": 60,
    "link_url_medium": 30,
    "ai_scam_detected": 55,
    "fuzzy_brand_usurpation": 45
}

# --- INITIALISATION DU CERVEAU NLP (RoBERTa) ---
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

def detect_homoglyphs(text: str) -> bool:
    """Détecte les caractères suspects non-latins (homoglyphes)"""
    return any(ord(c) > 127 for c in text)

def check_fuzzy_brands(text: str) -> List[str]:
    """ Détection de l'usurpation de marque par similarité """
    findings = []
    normalized_msg = normalize_text(text)
    words = normalized_msg.split()
    for brand in LOCAL_BRANDS:
        brand_norm = normalize_text(brand)
        if brand_norm in normalized_msg:
            findings.append(brand)
            continue
        for word in words:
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

def map_risk(score: int) -> dict:
    if score >= 80:
        return {"level": "CRITIQUE", "label": "SMS FRAUDULEUX CONFIRMÉ"}
    elif score >= 55:
        return {"level": "ÉLEVÉ", "label": "Probable arnaque"}
    elif score >= 35:
        return {"level": "MOYEN", "label": "SMS suspect"}
    else:
        return {"level": "FAIBLE", "label": "Risque faible"}

# --- FONCTION PRINCIPALE (ASYNCHRONE) ---
async def analyze_sms_advanced(sender: str, text: str, image_path: str = None) -> Dict[str, Any]:
    """ ANALYSE MULTIMODALE ANAP-CM (Async pour support URL analysis) """
    
    # 0. Vérification connectivité réseau
    if not check_internet():
        logger.info("[INFO] Mode local activé.")

    # 1. OCR (Vision Artificielle) si image
    if image_path:
        try:
            image_text = pytesseract.image_to_string(Image.open(image_path), lang='fra')
            text = (text or "") + " " + image_text
        except Exception as e:
            logger.error(f"Erreur OCR : {e}")

    text_unnormalized = text or ""
    text_lower = normalize_text(text_unnormalized)
    
    report = {
        "sms": text_unnormalized,
        "evidence": [],
        "score": 0,
        "risk_level": "FAIBLE",
        "analysis_type": "MULTIMODAL_CM"
    }

    # 1b. Détection de langue
    try:
        lang = detect(text_unnormalized) if len(text_unnormalized.strip()) > 3 else "unknown"
        report["detected_lang"] = lang
        if lang not in ("fr", "en", "ff", "unknown"):
            report["score"] += WEIGHTS["scam_word"]
            report["evidence"].append(f"Langue suspecte détectée : '{lang}'")
    except:
        report["detected_lang"] = "unknown"

    # 2. Expéditeur
    sender_info = classify_sender_number(sender) if sender else {"type":"unknown","normalized":None,"is_mobile":False}
    report["sender"] = sender_info

    if sender_info["type"] in ["shortcode", "alphatag"]:
        report["score"] += WEIGHTS["short_code_sender"]
        report["evidence"].append(f"Expéditeur spécial détecté: {sender_info['type']}")

    if sender_info["type"] == "mobile" and sender_info.get("normalized"):
        if not str(sender_info["normalized"]).startswith("+237"):
            report["score"] += WEIGHTS["spoofed_number"]
            report["evidence"].append("Origine hors Cameroun (Suspicion de Spoofing)")

    # 3. Usurpation de marque
    usurped = check_fuzzy_brands(text_unnormalized)
    if usurped:
        report["score"] += WEIGHTS["fuzzy_brand_usurpation"]
        report["evidence"].append(f"Usurpation de marque probable : {', '.join(usurped)}")

    # 4. Sémantique AI
    if model and tokenizer and text_unnormalized:
        try:
            inputs = tokenizer(text_unnormalized, return_tensors="pt", truncation=True, max_length=512)
            with torch.no_grad():
                probs = torch.nn.functional.softmax(model(**inputs).logits, dim=-1)
                if probs[0][1] > 0.60:
                    report["score"] += WEIGHTS["ai_scam_detected"]
                    report["evidence"].append("IA : Intention frauduleuse détectée")
        except: pass

    # 5. Tokens et Mots-clés
    for token in URGENT_TOKENS:
        if token in text_lower:
            report["score"] += WEIGHTS["urgent_word"]
            report["evidence"].append(f"Urgence détectée: {token}")
            break
            
    for token in SCAM_TOKENS:
        if token in text_lower:
            report["score"] += WEIGHTS["scam_word"]
            report["evidence"].append(f"Mot de fraude détecté: {token}")
            break

    for token in MOBILEMONEY_TOKENS:
        if token in text_lower:
            report["score"] += WEIGHTS["mobile_money_token"]
            report["evidence"].append(f"Mention Mobile Money: {token}")
            break

    if MONEY_PAT.search(text_unnormalized):
        report["score"] += WEIGHTS["money_pattern"]
        report["evidence"].append("Pattern financier détecté")

    if detect_homoglyphs(text_unnormalized):
        report["score"] += 10
        report["evidence"].append("Caractères spéciaux suspects (Homoglyphes)")

    # 6. Analyse de Liens (Async)
    links = re.findall(r"https?://[^\s]+", text_unnormalized, flags=re.IGNORECASE)
    if links:
        report["score"] += WEIGHTS["has_link"]
        report["links"] = links
        for link in links:
            try:
                url_res = await analyze_url(link)
                risk = url_res.get("risk", "").upper()
                if any(k in risk for k in ["CRITIQUE", "DANGER", "ÉLEVÉ", "ELEVE"]):
                    report["score"] += WEIGHTS["link_url_bad"]
                    report["evidence"].append(f"Lien dangereux détecté : {link}")
                elif "MOYEN" in risk:
                    report["score"] += WEIGHTS["link_url_medium"]
                    report["evidence"].append(f"Lien suspect détecté : {link}")
            except: pass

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