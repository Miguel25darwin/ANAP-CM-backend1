from fastapi import APIRouter, HTTPException, Body
from pydantic import BaseModel
from typing import Optional
from services.url_service import analyze_url
from services.sms_service import analyze_sms_advanced

router = APIRouter()

class URLRequest(BaseModel):
    url: str

class SMSRequest(BaseModel):
    text: str
    sender: Optional[str] = None

@router.post("/url")
async def analyze_url_endpoint(payload: URLRequest):
    """Analyse une URL pour détecter le phishing"""
    if not payload.url:
        raise HTTPException(status_code=400, detail="URL requise")
    return analyze_url(payload.url)

@router.post("/sms")
async def analyze_sms_endpoint(payload: SMSRequest):
    """Analyse un SMS suspect"""
    if not payload.text:
        raise HTTPException(status_code=400, detail="Texte du SMS requis")
    return analyze_sms_advanced(payload.sender, payload.text)
