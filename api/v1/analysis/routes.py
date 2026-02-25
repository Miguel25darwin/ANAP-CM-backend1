from fastapi import APIRouter, HTTPException, Body, Depends
from pydantic import BaseModel
from typing import Optional, List
from sqlalchemy.orm import Session
from core.database import get_db
from api.deps import get_current_user
from models.user import User
from models.history import AnalysisHistory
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
    url = payload.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL requise")

    # Auto-fix: Ajout du protocole si manquant pour validators.url
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    result = await analyze_url(url)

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

@router.get("/history")
async def get_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Récupère l'historique d'analyse de l'utilisateur connecté"""
    history = db.query(AnalysisHistory).filter(AnalysisHistory.user_id == current_user.id).order_by(AnalysisHistory.created_at.desc()).all()
    return [{
        "id": h.id,
        "type": h.type,
        "content": h.content,
        "score": h.score,
        "risk_level": h.risk_level,
        "result": h.result_data,
        "created_at": h.created_at
    } for h in history]

@router.post("/history")
async def save_history(
    payload: dict = Body(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Sauvegarde une analyse dans le cloud pour l'utilisateur"""
    new_entry = AnalysisHistory(
        user_id=current_user.id,
        type=payload.get("type"),
        content=payload.get("content"),
        score=payload.get("score"),
        risk_level=payload.get("risk_level"),
        result_data=payload.get("result")
    )
    db.add(new_entry)
    db.commit()
    db.refresh(new_entry)
    return {"status": "success", "id": new_entry.id}
