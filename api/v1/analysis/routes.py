import logging
from fastapi import APIRouter, HTTPException, Body, Depends, File, UploadFile

logger = logging.getLogger("anap_cm.analysis_routes")
from pydantic import BaseModel
from typing import Optional
from services.url_service import analyze_url
from services.sms_service import analyze_sms_advanced
from services.call_service import analyze_call
from services.verdict_service import generate_human_verdict
from api.deps import get_current_user
from sqlalchemy.orm import Session
from core.database import get_db
from models import AnalysisHistory, User
from typing import List
from services.email_orchestrator import EmailOrchestrator
from schemas.email_schemas import RawEmailAnalyzeRequest
from core.config import settings

router = APIRouter()

# Initialisation de l'orchestrateur d'emails avec les clés d'API de la config
email_orchestrator = EmailOrchestrator(
    virustotal_api_key=settings.VT_API_KEY,
    safebrowsing_api_key=settings.SAFE_BROWSING_API_KEY,
    phishtank_api_key=settings.PHISHTANK_API_KEY,
    ipqs_api_key=settings.IPQS_API_KEY
)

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

@router.post("/email")
async def analyze_email_endpoint(
    payload: RawEmailAnalyzeRequest,
    db: Session = Depends(get_db)
):
    """Analyse un email complet (headers + body). Accepte texte brut ou Base64."""
    import base64
    raw_content = ""

    if payload.base64_content:
        try:
            raw_content = base64.b64decode(payload.base64_content).decode('utf-8', errors='replace')
        except Exception:
            raise HTTPException(status_code=400, detail="Base64 invalide ou encodage non supporté")
    elif payload.raw_content:
        raw_content = payload.raw_content
    else:
        raise HTTPException(status_code=400, detail="Contenu de l'email requis (raw_content ou base64_content)")

    try:
        result = await email_orchestrator.analyze_raw_email(
            raw_content=raw_content,
            db_session=db
        )
        return result
    except Exception as e:
        logger.error(f"Erreur orchestration email: {e}")
        raise HTTPException(status_code=500, detail=f"Erreur interne lors de l'analyse : {str(e)}")

@router.post("/email/file")
async def analyze_email_file_endpoint(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """Analyse un fichier email (.eml) directement via upload"""
    if not file.filename.lower().endswith(('.eml', '.txt', '.msg')):
         # On accepte quand même pour être flexible
         pass

    try:
        content_bytes = await file.read()
        raw_content = content_bytes.decode('utf-8', errors='replace')
        
        result = await email_orchestrator.analyze_raw_email(
            raw_content=raw_content,
            db_session=db
        )
        return result
    except Exception as e:
        logger.error(f"Erreur upload email: {e}")
        raise HTTPException(status_code=500, detail=f"Impossible de lire le fichier email : {str(e)}")
@router.post("/history")
async def save_history(
    payload: dict = Body(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Sauvegarde une analyse dans l'historique de l'utilisateur"""
    new_history = AnalysisHistory(
        user_id=current_user.id,
        type=payload.get("type"),
        content=payload.get("text") or payload.get("url"),
        score=payload.get("score"),
        risk_level=payload.get("riskLevel") or payload.get("risk_level"),
        result_data=payload
    )
    db.add(new_history)
    db.commit()
    return {"status": "success"}

@router.get("/history")
async def get_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Récupère l'historique des analyses de l'utilisateur formaté pour le front-end"""
    records = db.query(AnalysisHistory).filter(AnalysisHistory.user_id == current_user.id).order_by(AnalysisHistory.created_at.desc()).all()
    formatted_history = []
    for reg in records:
        # On essaie de récupérer l'objet AnalysisResult imbriqué si possible
        analysis_res = reg.result_data
        if isinstance(reg.result_data, dict) and "result" in reg.result_data:
            analysis_res = reg.result_data["result"]

        formatted_history.append({
            "id": str(reg.id),
            "type": reg.type or "URL",
            "content": reg.content,
            "date": reg.created_at.strftime("%d %b %Y, %H:%M"),
            "risk": reg.risk_level,
            "score": reg.score,
            "result": analysis_res
        })
    return formatted_history
