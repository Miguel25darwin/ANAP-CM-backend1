import os
import asyncio
import logging
import google.genai as genai

logger = logging.getLogger(__name__)

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")

# Réutilise le même client Gemini que ai_service.py
_client = None
if GOOGLE_API_KEY:
    _client = genai.Client(api_key=GOOGLE_API_KEY)
else:
    logger.warning("GOOGLE_API_KEY manquante : verdict_service en mode fallback local.")

MODEL_ID = "gemini-2.0-flash"

# --- PROMPTS PAR TYPE D'ANALYSE ---
_PROMPTS = {
    "url": (
        "Tu es un expert en cybersécurité pour l'ANAP-CM (Cameroun). "
        "Voici le résultat technique d'une analyse d'URL :\n{data}\n\n"
        "Rédige un verdict humain en 2 phrases maximum, percutant et clair pour un citoyen camerounais. "
        "Commence par une émoticône (🚨 si dangereux, ⚠️ si suspect, ✅ si sûr). "
        "Ne répète pas les chiffres techniques. "
        "Réponds en français uniquement."
    ),
    "sms": (
        "Tu es un expert en cybersécurité pour l'ANAP-CM (Cameroun). "
        "Voici le résultat technique d'une analyse de SMS :\n{data}\n\n"
        "Rédige un verdict humain en 2 phrases maximum, percutant et clair pour un citoyen camerounais. "
        "Commence par une émoticône (🚨 si fraude confirmée, ⚠️ si suspect, ✅ si légitime). "
        "Mentionne l'action à faire (ex: 'Ne répondez pas', 'Signalez à l'ANTIC'). "
        "Réponds en français uniquement."
    ),
    "call": (
        "Tu es un expert en cybersécurité pour l'ANAP-CM (Cameroun). "
        "Voici le résultat technique d'une analyse d'appel téléphonique :\n{data}\n\n"
        "Rédige un verdict humain en 2 phrases maximum, percutant et clair pour un citoyen camerounais. "
        "Commence par une émoticône (🚨 si fraude/wangiri, ⚠️ si suspect, ✅ si appel légitime). "
        "Mentionne si la personne doit rappeler ou non. "
        "Réponds en français uniquement."
    ),
}

# --- FALLBACKS LOCAUX (si Gemini indisponible) ---
_FALLBACKS = {
    "CRITIQUE": {
        "url":  "🚨 URL DANGEREUSE : Ce lien est signalé comme malveillant. Ne cliquez pas et signalez-le à l'ANTIC.",
        "sms":  "🚨 SMS FRAUDULEUX : Ce message est une tentative d'arnaque confirmée. Ne répondez pas et supprimez-le.",
        "call": "🚨 APPEL FRAUDULEUX : Ce numéro est associé à une arnaque. Ne rappelez pas et bloquez-le.",
    },
    "ÉLEVÉ": {
        "url":  "⚠️ LIEN SUSPECT : Cette URL présente des risques élevés. Évitez de la visiter et restez vigilant.",
        "sms":  "⚠️ SMS SUSPECT : Ce message contient des signaux d'alerte. Ne cliquez sur aucun lien et ne répondez pas.",
        "call": "⚠️ APPEL SUSPECT : Ce numéro montre des signes de fraude. Ne rappelez pas sans vérification.",
    },
    "MOYEN": {
        "url":  "⚠️ URL DOUTEUSE : Quelques anomalies ont été détectées. Procédez avec prudence si vous devez ouvrir ce lien.",
        "sms":  "⚠️ SMS DOUTEUX : Ce message contient des éléments inhabituels. Vérifiez l'identité de l'expéditeur avant d'agir.",
        "call": "⚠️ APPEL DOUTEUX : Quelques anomalies détectées. Identifiez votre interlocuteur avant de partager des informations.",
    },
    "FAIBLE": {
        "url":  "✅ LIEN SÛREMENT LÉGITIME : Aucune anomalie majeure détectée. Restez toujours vigilant.",
        "sms":  "✅ SMS APPAREMMENT LÉGITIME : Ce message ne présente pas de signaux d'alerte évidents.",
        "call": "✅ APPEL APPAREMMENT LÉGITIME : Aucune anomalie détectée sur ce numéro.",
    },
}


def _get_risk_level(data: dict) -> str:
    """Extrait le niveau de risque du résultat d'analyse."""
    for key in ("risk_level", "risk", "level"):
        val = str(data.get(key, "")).upper()
        if val:
            # Normalise les variants (ex: "CRITIQUE - BLOCAGE" → "CRITIQUE")
            if "CRITIQUE" in val:
                return "CRITIQUE"
            if "ÉLEVÉ" in val or "ELEVE" in val or "HIGH" in val:
                return "ÉLEVÉ"
            if "MOYEN" in val or "MEDIUM" in val:
                return "MOYEN"
    return "FAIBLE"


async def generate_human_verdict(analysis_result: dict, analysis_type: str) -> str:
    """
    Transforme un résultat d'analyse technique en verdict humain via Gemini.
    
    Args:
        analysis_result: Le dict retourné par analyze_url / analyze_sms_advanced / analyze_call
        analysis_type:   "url" | "sms" | "call"
    
    Returns:
        Une chaîne de texte : le verdict humain (2 phrases max, avec émoticône).
    """
    if analysis_type not in _PROMPTS:
        return "⚠️ Type d'analyse inconnu."

    # Résumé compact pour ne pas surcharger le prompt
    summary = {
        "score": analysis_result.get("final_score") or analysis_result.get("score", 0),
        "risk": _get_risk_level(analysis_result),
        "evidence": analysis_result.get("evidence", [])[:5],  # 5 preuves max
        "verdict": analysis_result.get("verdict", ""),
    }

    if _client:
        prompt = _PROMPTS[analysis_type].format(data=str(summary))
        for attempt in range(3):
            try:
                response = await _client.aio.models.generate_content(
                    model=MODEL_ID,
                    contents=prompt
                )
                return response.text.strip()
            except Exception as e:
                err = str(e)
                if "429" in err or "quota" in err.lower():
                    wait = 2 ** attempt
                    logger.warning(f"Gemini quota (429) – retry {attempt+1}/3 dans {wait}s")
                    await asyncio.sleep(wait)
                else:
                    logger.error(f"Gemini verdict error : {e}")
                    break

    # Fallback local : message statique selon le niveau de risque
    risk = _get_risk_level(analysis_result)
    return _FALLBACKS.get(risk, _FALLBACKS["FAIBLE"]).get(analysis_type, "Analyse terminée.")
