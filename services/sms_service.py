import regex as re
import phonenumbers
from langdetect import detect, DetectorFactory
from typing import Dict, Any
from .url_service import analyze_url
DetectorFactory.seed = 0

MONEY_PAT = re.compile(r"(?:(?:fcfa|fc|xaf|\bfrs\b)|\b\d{3,}(?:,\d{3})*(?:\.\d+)?\b)", re.IGNORECASE)
URGENT_TOKENS = ["urgent", "immédiat", "maintenant", "votre compte sera bloqué", "dernière chance", "action requise", "expir"]
SCAM_TOKENS = ["gagn","félicit","lotteri","prix","récompense","cliquez","lien","code","pin","payer","frais","verification","vérification"]
MOBILEMONEY_TOKENS = ["orange money","om","om-money","mobile money","mtn","mtn momo"]

WEIGHTS = {
    "has_link": 25,
    "money_pattern": 20,
    "urgent_word": 12,
    "scam_word": 8,
    "mobile_money_token": 18,
    "short_code_sender": 25,
    "spoofed_number": 30,
    "link_url_bad": 50,
    "link_url_medium": 25
}

def classify_sender_number(sender: str) -> Dict[str,Any]:
    try:
        parsed = phonenumbers.parse(sender, "CM")
        ntype = phonenumbers.number_type(parsed)
        is_mobile = ntype in (phonenumbers.NumberType.FIXED_LINE_OR_MOBILE, phonenumbers.NumberType.MOBILE)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        raw = re.sub(r"\D","", sender)
        if len(raw) <= 5:
            return {"type":"shortcode","normalized": raw, "is_mobile": False}
        return {"type":"mobile","normalized": e164, "is_mobile": is_mobile}
    except Exception:
        nums = re.sub(r"\D","", str(sender))
        if 1 <= len(nums) <= 5:
            return {"type":"shortcode","normalized": nums, "is_mobile": False}
        return {"type":"unknown","normalized": sender, "is_mobile": False}

def extract_links(text: str):
    links = re.findall(r"https?://[^\s]+", text, flags=re.IGNORECASE)
    bare = re.findall(r"\b(?:www\.)[^\s]+\b", text, flags=re.IGNORECASE)
    return links + bare

def detect_homoglyphs(text: str) -> bool:
    return any(ord(c) > 127 for c in text)

def map_risk(score: int) -> dict:
    if score >= 90:
        return {"code": 6, "level": "DANGEREUX"}
    elif score >= 70:
        return {"code": 5, "level": "ÉLEVÉ"}
    elif score >= 50:
        return {"code": 4, "level": "MOYEN"}
    elif score >= 30:
        return {"code": 3, "level": "FAIBLE"}
    elif score >= 15:
        return {"code": 2, "level": "TRÈS FAIBLE"}
    else:
        return {"code": 1, "level": "MINIME"}

def analyze_sms_advanced(sender: str, text: str) -> Dict[str,Any]:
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
            url_result = analyze_url(link)
        except Exception:
            url_result = {"risk":"UNKNOWN"}
        report.setdefault("url_checks",[]).append({link: url_result})
        risk = url_result.get("risk","").upper()
        if "ÉLEVÉ" in risk or "ELEVÉ" in risk:
            report["score"] += WEIGHTS["link_url_bad"]; report["evidence"].append(f"Lien dangereux: {link}")
        elif "MOYEN" in risk:
            report["score"] += WEIGHTS["link_url_medium"]; report["evidence"].append(f"Lien suspect: {link}")

    if MONEY_PAT.search(text):
        report["score"] += WEIGHTS["money_pattern"]; report["evidence"].append("Montant financier détecté")
    for t in URGENT_TOKENS:
        if t in text_lower:
            report["score"] += WEIGHTS["urgent_word"]; report["evidence"].append(f"Urgence détectée: {t}"); break
    for t in SCAM_TOKENS:
        if t in text_lower:
            report["score"] += 20; report["evidence"].append(f"Mot suspect: {t}")
    for t in MOBILEMONEY_TOKENS:
        if t in text_lower:
            report["score"] += WEIGHTS["mobile_money_token"]; report["evidence"].append(f"Mention Mobile Money: {t}")

    if detect_homoglyphs(text):
        report["score"] += 10; report["evidence"].append("Caractères non ASCII / homoglyphes")

    if sender_info["type"] == "mobile" and sender_info.get("normalized"):
        if not sender_info["normalized"].startswith("+237"):
            report["score"] += WEIGHTS["spoofed_number"]; report["evidence"].append("Numéro non-Cameroun (possible spoofing)")

    s = report["score"]
    risk = map_risk(report["score"])

    report["risk_level"] = risk["level"]
    report["risk_label"] = risk["label"]

    return report
def map_risk(score: int) -> dict:
    if score >= 80:
        return {"level": "CRITIQUE", "label": "SMS FRAUDULEUX CONFIRMÉ"}
    elif score >= 60:
        return {"level": "ELEVE", "label": "Probable arnaque"}
    elif score >= 40:
        return {"level": "MOYEN", "label": "SMS suspect"}
    else:
        return {"level": "FAIBLE", "label": "Risque faible"}
def analyze_sms(data: dict):
    sender = data.get("sender", "")
    text = data.get("text", "")
    return analyze_sms_advanced(sender, text)

