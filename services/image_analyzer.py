# ANAP-CM — Image Analyzer Service — @MIGuel25
# Fichier indépendant. Ne pas modifier les fichiers existants.

import base64
import io
import re
import logging
import asyncio
from typing import Dict, Any, List

from PIL import Image
import pytesseract
from pyzbar.pyzbar import decode

# Importations des services existants pour l'analyse croisée
from services.url_service import analyze_url
from services.call_service import analyze_call
from services.sms_service import analyze_sms_advanced

logger = logging.getLogger("anap_image_analyzer")

# Regex pour extraction
URL_REGEX = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
PHONE_REGEX = r'\+?237\s?[236]\d{2}\s?\d{2}\s?\d{2}\s?\d{2}' # Pattern Cameroun

async def analyze_image(base64_image: str, mime_type: str) -> Dict[str, Any]:
    """
    Analyse une image pour détecter du contenu frauduleux via OCR et QR-Code.
    """
    try:
        # --- ÉTAPE 1 : VALIDATION ---
        # Nettoyage base64 si présent (data:image/png;base64,...)
        if "," in base64_image:
            base64_image = base64_image.split(",")[1]
        
        image_data = base64.b64decode(base64_image)
        
        # Vérification taille (5MB max décompressé approx)
        if len(image_data) > 5 * 1024 * 1024:
            return {"error": "Image trop volumineuse (max 5MB)"}

        try:
            img = Image.open(io.BytesIO(image_data))
            img.verify() # Vérification corruption
            img = Image.open(io.BytesIO(image_data)) # Re-ouvrir pour traitement
        except Exception as e:
            return {"error": f"Image corrompue ou format non supporté : {str(e)}"}

        # --- ÉTAPE 2 : OCR (pytesseract) ---
        # Tesseract est bloquant, on l'exécute dans un thread pool
        loop = asyncio.get_event_loop()
        ocr_text = await loop.run_in_executor(None, lambda: pytesseract.image_to_string(img, lang="fra+eng"))
        
        # --- ÉTAPE 3 : QR CODES (pyzbar) ---
        qr_results = await loop.run_in_executor(None, decode, img)
        qr_urls = []
        for qr in qr_results:
            content = qr.data.decode("utf-8")
            if re.match(URL_REGEX, content, re.IGNORECASE):
                qr_urls.append(content)

        # --- ÉTAPE 4 : ANALYSE DES MENACES EXTRAITES ---
        found_urls = list(set(re.findall(URL_REGEX, ocr_text, re.IGNORECASE) + qr_urls))
        found_phones = list(set(re.findall(PHONE_REGEX, ocr_text)))
        
        threats_found = []
        tasks = []

        # Analyse des URLs
        for url in found_urls:
            tasks.append(analyze_url(url))
        
        # Analyse des numéros
        for phone in found_phones:
            tasks.append(analyze_call(phone))
            
        # Exécution parallèle des analyses croisées
        analysis_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        total_score = 0
        reasons = []

        for i, res in enumerate(analysis_results):
            if isinstance(res, Exception):
                continue
            
            # Traitement score URL
            if "final_score" in res:
                score = res["final_score"]
                content = found_urls[i]
                type_t = "url"
                if score >= 50:
                    total_score += (score * 0.5) # Impact pondéré sur l'image
                    threats_found.append({"type": "url", "content": content, "score": score, "reason": res.get("reason", ["URL suspecte"])[0]})
            
            # Traitement score Call (pour les phones qui arrivent après les URLs dans la liste tasks)
            elif "score" in res and i >= len(found_urls):
                score = res["score"]
                content = found_phones[i - len(found_urls)]
                type_t = "phone_number"
                if score >= 50:
                    total_score += (score * 0.4)
                    threats_found.append({"type": "phone_number", "content": content, "score": score, "reason": res.get("evidence", ["Numéro suspect"])[0]})

        # Détection patterns frauduleux dans le texte OCR
        suspicious_patterns = ["orange money", "mtn momo", "gagnant", "félicitations", "code secret", "transfert", "bloqué"]
        for pattern in suspicious_patterns:
            if pattern in ocr_text.lower():
                total_score += 20
                reasons.append(f"Mot-clé suspect détecté : {pattern}")

        # Bonus QR Code
        if qr_urls:
            total_score += 15
            reasons.append(f"{len(qr_urls)} QR Code(s) détecté(s)")

        # Plafonnement
        final_score = min(int(total_score), 100)
        
        verdict = "SAFE"
        if final_score >= 80: verdict = "DANGER"
        elif final_score >= 50: verdict = "WARNING"

        return {
            "score": final_score,
            "verdict": verdict,
            "ocr_text": ocr_text[:1000], # Tronqué pour le retour API
            "qr_codes_found": qr_urls,
            "threats_found": threats_found,
            "reason": " | ".join(reasons) if reasons else "Analyse visuelle terminée"
        }

    except Exception as e:
        logger.error(f"Erreur Image Analyzer: {str(e)}")
        return {"error": f"Erreur interne lors de l'analyse d'image : {str(e)}"}
