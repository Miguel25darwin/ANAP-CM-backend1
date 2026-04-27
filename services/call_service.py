import os
import logging
import phonenumbers
import httpx  # Pour IPQualityScore et les bases locales
from twilio.rest import Client
from typing import Dict, Any

logger = logging.getLogger(__name__)

# --- CONFIGURATION ---
TWILIO_SID = os.getenv("TWILIO_ACCOUNT_SID")
TWILIO_TOKEN = os.getenv("TWILIO_AUTH_TOKEN")
IPQS_KEY = os.getenv("IPQS_API_KEY") # Pour la réputation mondiale

# Simulation d'une base locale (Douala/Yaoundé/ANTIC)
BLACKLIST_LOCALE = ["+237650000000", "+237670000000"] 

async def analyze_call(phone_number: str, duration: int = 0) -> Dict[str, Any]:
    score = 0
    evidence = []
    details = {}

    # 1. VALIDATION D'ORIGINE (Google Phonenumbers)
    try:
        parsed_num = phonenumbers.parse(phone_number, "CM")
        if not phonenumbers.is_valid_number(parsed_num):
            score += 50
            evidence.append("Structure invalide : Numéro fictif détecté")
    except:
        return {"risk": "CRITIQUE", "score": 100, "label": "Format de numéro impossible"}

    # 2. DÉTECTION FLASH CALLS & WANGIRI (Analyse de durée)
    if 0 < duration <= 2:
        score += 60  # Seuil Wangiri conforme aux specs
        evidence.append(f"ALERTE WANGIRI : Appel suspect de {duration}s (Flash Call)")

    # 3. NATURE DE LA LIGNE & CNAM (Twilio Lookup)
    if TWILIO_SID and TWILIO_TOKEN:
        try:
            client = Client(TWILIO_SID, TWILIO_TOKEN)
            # On récupère le type de ligne ET le nom du propriétaire (CNAM)
            lookup = client.lookups.v2.phone_numbers(phone_number).fetch(
                fields='line_type_intelligence,caller_name'
            )
            
            line_type = lookup.line_type_intelligence.get('type') # mobile, voip, landline
            carrier = lookup.line_type_intelligence.get('carrier_name')
            caller_name = lookup.caller_name.get('caller_name') if lookup.caller_name else None

            # Condition VoIP
            if line_type == "voip":
                score += 80
                evidence.append("FRAUDE : Numéro VoIP détecté (Usurpation d'identité probable)")
            
            # Condition CNAM
            if caller_name:
                evidence.append(f"CNAM : Propriétaire enregistré : {caller_name}")
            
            evidence.append(f"Opérateur : {carrier} ({line_type})")
        except Exception as e:
            logger.error(f"Erreur Twilio : {e}")

    # 4. ANALYSE DE RÉPUTATION (IPQualityScore)
    if IPQS_KEY:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                url = f"https://www.ipqualityscore.com/api/json/phone/{IPQS_KEY}/{phone_number}"
                res = await client.get(url)
                data = res.json()
                if data.get("fraud_score", 0) > 80:
                    score += 40
                    evidence.append("REPUTATION : Numéro signalé pour Robocalling mondial")
        except: pass

    # 5. INTELLIGENCE DE PROXIMITÉ (Bases Locales ANTIC/Cameroun)
    if phone_number in BLACKLIST_LOCALE:
        score += 100
        evidence.append("ANTIC : Ce numéro est répertorié dans la base des fraudeurs au Cameroun")

    # --- VERDICT FINAL ---
    final_score = min(score, 100)
    risk = "FAIBLE"
    if final_score >= 80: risk = "CRITIQUE"
    elif final_score >= 55: risk = "ÉLEVÉ"
    elif final_score >= 35: risk = "MOYEN"

    return {
        "verdict": "BLOQUER" if final_score >= 60 else ("SUSPECT" if final_score >= 40 else "AUTORISER"),
        "risk_level": risk,
        "score": final_score,
        "evidence": evidence
    }