from fastapi import APIRouter, HTTPException, Body
from pydantic import BaseModel
from typing import Optional
from services.url_service import analyze_url
from services.sms_service import analyze_sms_advanced
from services.call_service import analyze_call
from services.verdict_service import generate_human_verdict

router = APIRouter()

class URLRequest(BaseModel):
    url: str

class SMSRequest(BaseModel):
    text: str
    sender: Optional[str] = None

class CallRequest(BaseModel):
    phone_number: str
    duration: Optional[int] = 0  # Durée de l'appel en secondes (0 = appel manqué)

@router.post("/url")
async def analyze_url_endpoint(payload: URLRequest):
    """Analyse une URL pour détecter le phishing"""
    if not payload.url:
        raise HTTPException(status_code=400, detail="URL requise")

    result = await analyze_url(payload.url)

    # Si l'URL est invalide ou incomplète, on renvoie une erreur 400 avec le motif
    if not result.get("valid", True):
        raise HTTPException(status_code=400, detail=result["reason"][0])

    result["human_verdict"] = await generate_human_verdict(result, "url")
    return result

@router.post("/sms")
async def analyze_sms_endpoint(payload: SMSRequest):
    """Analyse un SMS suspect"""
    if not payload.text:
        raise HTTPException(status_code=400, detail="Texte du SMS requis")
<<<<<<< HEAD
    return await analyze_sms_advanced(payload.sender, payload.text)
=======

    result = await analyze_sms_advanced(payload.sender, payload.text)
    result["human_verdict"] = await generate_human_verdict(result, "sms")
    return result

@router.post("/call")
async def analyze_call_endpoint(payload: CallRequest):
    """Analyse un appel entrant : VoIP, Wangiri, Opérateur et Géographie."""
    if not payload.phone_number:
        raise HTTPException(status_code=400, detail="Numéro de téléphone requis")

    result = await analyze_call(
        phone_number=payload.phone_number,
        duration=payload.duration
    )
    result["human_verdict"] = await generate_human_verdict(result, "call")
    return result
>>>>>>> origin/main
