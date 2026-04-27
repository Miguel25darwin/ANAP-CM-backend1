import re
import uuid
import base64
import asyncio
import logging
from datetime import datetime
from typing import List, Optional, Dict, Any

from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session, joinedload
from sqlalchemy import func, or_

from core.database import get_db
from api.deps import get_current_user
from models.user import User
from models.publication_models import (
    AnapPublication,
    AnapPublicationImage,
    AnapPublicationExtractedThreat,
    AnapPublicationLike,
    AnapPublicationReport
)
from models.mobile_models import AnapMobileUserConsent
from schemas.publication_schemas import (
    PublicationCreateRequest,
    PublicationAnalyzeRequest,
    PublicationAnalyzeResponse,
    PublicationResponse,
    PublicationImageResponse,
    AnalysisDetailItem,
    LikeResponse,
    ReportRequest
)

# Utils & Services
from services.image_analyzer import analyze_image
from services.url_service import analyze_url
from services.sms_service import analyze_sms_advanced
from services.call_service import analyze_call
from services.threat_storage import store_confirmed_threats

logger = logging.getLogger("anap_publications")

router = APIRouter(prefix="/api/publications", tags=["Publications"])

# Configuration dossiers
UPLOAD_DIR_POSTS = "static/posts"
UPLOAD_DIR_AVATARS = "static/avatars"

# ─────────────────────────────────────────────
# UTILITAIRES
# ─────────────────────────────────────────────

def save_base64_image(b64_data: str, folder: str, prefix: str = "img") -> str:
    """Sauvegarde une image base64 sur le disque local."""
    if "," in b64_data:
        b64_data = b64_data.split(",")[1]
    
    img_id = str(uuid.uuid4())
    filename = f"{prefix}_{img_id}.jpg"
    filepath = os.path.join(folder, filename)
    
    with open(filepath, "wb") as f:
        f.write(base64.b64decode(b64_data))
    
    return f"/static/{os.path.basename(folder)}/{filename}"

# ─────────────────────────────────────────────
# A. POST /api/publications/analyze
# ─────────────────────────────────────────────

@router.post("/analyze", response_model=PublicationAnalyzeResponse)
async def analyze_publication_content(
    body: PublicationAnalyzeRequest,
    current_user: User = Depends(get_current_user)
):
    """
    Analyse le contenu (texte + images) sans persistance.
    """
    tasks = []
    
    # 1. Analyse Texte (URL, Phone, SMS)
    text = body.text_content or ""
    
    # Extraction Regex simple
    urls = list(set(re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', text)))
    phones = list(set(re.findall(r'\+?237\s?[236]\d{2}\s?\d{2}\s?\d{2}\s?\d{2}', text)))
    
    for u in urls: tasks.append(analyze_url(u))
    for p in phones: tasks.append(analyze_call(p))
    if text: tasks.append(analyze_sms_advanced(current_user.username or str(current_user.id), text))
    
    # 2. Analyse Images
    if body.images and body.image_types:
        for i, b64 in enumerate(body.images):
            mime = body.image_types[i] if i < len(body.image_types) else "image/jpeg"
            tasks.append(analyze_image(b64, mime))
            
    results = await asyncio.gather(*tasks, return_exceptions=True)
    
    details = []
    total_weighted_score = 0
    weights_sum = 0
    
    for i, res in enumerate(results):
        if isinstance(res, Exception): continue
        
        score = res.get("score") or res.get("final_score", 0)
        verdict = res.get("verdict") or res.get("risk_level", "SAFE")
        
        # Mapping type pour le retour
        if i < len(urls):
            details.append(AnalysisDetailItem(type="url", content=urls[i], score=score, reason=res.get("reason", ["URL suspecte"])[0]))
            total_weighted_score += score * 1.5
            weights_sum += 1.5
        elif i < len(urls) + len(phones):
            idx = i - len(urls)
            details.append(AnalysisDetailItem(type="phone", content=phones[idx], score=score, reason=res.get("evidence", ["Numéro suspect"])[0]))
            total_weighted_score += score * 1.3
            weights_sum += 1.3
        elif text and i == len(urls) + len(phones):
            details.append(AnalysisDetailItem(type="sms", content=text[:50], score=score, reason=res.get("label", "Analyse texte")))
            total_weighted_score += score * 1.0
            weights_sum += 1.0
        else:
            # Image
            details.append(AnalysisDetailItem(type="image", content="Image jointe", score=score, reason=res.get("reason", "Analyse visuelle")))
            total_weighted_score += score * 1.2
            weights_sum += 1.2
            
    global_score = int(total_weighted_score / weights_sum) if weights_sum > 0 else 0
    global_score = min(global_score, 100)
    
    final_verdict = "SAFE"
    if global_score >= 70: final_verdict = "DANGER"
    elif global_score >= 40: final_verdict = "WARNING"
    
    return {
        "global_score": global_score,
        "verdict": final_verdict,
        "details": details,
        "can_publish": global_score < 70,
        "requires_warning": global_score >= 40
    }

# ─────────────────────────────────────────────
# B. POST /api/publications
# ─────────────────────────────────────────────

@router.post("/", response_model=PublicationResponse)
async def create_publication(
    body: PublicationCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Crée une nouvelle publication après analyse forcée.
    """
    # 1. Vérification Consentement (si table mobile présente)
    try:
        consent = db.query(AnapMobileUserConsent).filter(
            AnapMobileUserConsent.user_id == current_user.id,
            AnapMobileUserConsent.accepted == True
        ).first()
        if not consent:
            logger.info(f"Utilisateur {current_user.id} publie sans consentement mobile formel.")
    except: pass

    # 2. Analyse Complète
    analysis = await analyze_publication_content(
        PublicationAnalyzeRequest(text_content=body.text_content, images=body.images, image_types=body.image_types),
        current_user
    )
    
    if not analysis["can_publish"]:
        raise HTTPException(status_code=422, detail="Publication bloquée — contenu dangereux détecté")

    # 3. Sauvegarde Publication
    new_pub = AnapPublication(
        author_id=current_user.id,
        text_content=body.text_content,
        content_type="mixed" if body.images else "text",
        analysis_score=analysis["global_score"],
        analysis_verdict=analysis["verdict"],
        analysis_details=[d.dict() for d in analysis["details"]],
        is_visible=True,
        is_confirmed_threat=analysis["global_score"] >= 50
    )
    db.add(new_pub)
    db.flush() # Pour avoir l'ID

    # 4. Sauvegarde Images
    if body.images:
        for i, b64 in enumerate(body.images):
            # On cherche le score de l'image correspondante dans les détails
            img_score = 0
            img_verdict = "SAFE"
            img_details = {}
            
            # Sauvegarde physique
            url_path = save_base64_image(b64, UPLOAD_DIR_POSTS, prefix=f"pub_{new_pub.id[:8]}")
            
            new_img = AnapPublicationImage(
                publication_id=new_pub.id,
                image_path=url_path,
                image_analysis_score=0, # Simplification
                image_analysis_verdict="SAFE"
            )
            db.add(new_img)

    # 5. Extraction des Menaces (pour stockage ultérieur)
    threats_to_store = []
    for detail in analysis["details"]:
        if detail.score >= 50:
            threat = AnapPublicationExtractedThreat(
                publication_id=new_pub.id,
                threat_type=detail.type,
                threat_content=detail.content,
                analysis_score=detail.score,
                analysis_verdict="DANGER" if detail.score >= 70 else "WARNING",
                analysis_detail={"reason": detail.reason}
            )
            db.add(threat)
            threats_to_store.append({"type": detail.type, "content": detail.content, "score": detail.score})

    db.commit()
    db.refresh(new_pub)

    # 6. Stockage Communautaire (Async background)
    if threats_to_store:
        asyncio.create_task(store_confirmed_threats(new_pub.id, threats_to_store, db))

    return _map_publication(new_pub, current_user, False)

# ─────────────────────────────────────────────
# C. GET /api/publications (List)
# ─────────────────────────────────────────────

@router.get("/", response_model=List[PublicationResponse])
def list_publications(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    type: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Liste les publications visibles.
    """
    offset = (page - 1) * limit
    query = db.query(AnapPublication).filter(AnapPublication.is_visible == True)
    
    if type:
        query = query.filter(AnapPublication.content_type == type)
        
    pubs = query.order_by(AnapPublication.created_at.desc()).offset(offset).limit(limit).all()
    
    return [_map_publication(p, current_user, _is_liked_by_me(p, current_user, db)) for p in pubs]

# ─────────────────────────────────────────────
# D. GET /api/publications/user/:user_id
# ─────────────────────────────────────────────

@router.get("/user/{user_id}", response_model=List[PublicationResponse])
def list_user_publications(
    user_id: int,
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    offset = (page - 1) * limit
    
    query = db.query(AnapPublication).filter(AnapPublication.author_id == user_id)
    
    # Si c'est l'utilisateur lui-même, il voit ses posts masqués
    if user_id != current_user.id:
        query = query.filter(AnapPublication.is_visible == True)
        
    pubs = query.order_by(AnapPublication.created_at.desc()).offset(offset).limit(limit).all()
    
    return [_map_publication(p, current_user, _is_liked_by_me(p, current_user, db)) for p in pubs]

# ─────────────────────────────────────────────
# E. DELETE /api/publications/:id (Soft delete)
# ─────────────────────────────────────────────

@router.delete("/{pub_id}")
def delete_publication(
    pub_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    pub = db.query(AnapPublication).filter(AnapPublication.id == pub_id).first()
    if not pub:
        raise HTTPException(status_code=404, detail="Publication non trouvée")
    
    if pub.author_id != current_user.id:
        raise HTTPException(status_code=403, detail="Vous ne pouvez supprimer que vos propres publications")
    
    pub.is_visible = False
    db.commit()
    return {"success": True}

# ─────────────────────────────────────────────
# F. POST /api/publications/:id/like
# ─────────────────────────────────────────────

@router.post("/{pub_id}/like", response_model=LikeResponse)
def toggle_like(
    pub_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    existing = db.query(AnapPublicationLike).filter(
        AnapPublicationLike.publication_id == pub_id,
        AnapPublicationLike.user_id == current_user.id
    ).first()
    
    pub = db.query(AnapPublication).filter(AnapPublication.id == pub_id).first()
    if not pub: raise HTTPException(status_code=404, detail="Publication non trouvée")

    if existing:
        db.delete(existing)
        pub.likes_count = max(0, pub.likes_count - 1)
        liked = False
    else:
        new_like = AnapPublicationLike(publication_id=pub_id, user_id=current_user.id)
        db.add(new_like)
        pub.likes_count += 1
        liked = True
    
    db.commit()
    return {"liked": liked, "likes_count": pub.likes_count}

# ─────────────────────────────────────────────
# G. POST /api/publications/:id/report
# ─────────────────────────────────────────────

@router.post("/{pub_id}/report")
def report_publication(
    pub_id: str,
    body: ReportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    new_report = AnapPublicationReport(
        publication_id=pub_id,
        reported_by=current_user.id,
        reason=body.reason
    )
    db.add(new_report)
    
    # Seuil de 3 signalements
    count = db.query(AnapPublicationReport).filter(AnapPublicationReport.publication_id == pub_id).count()
    if count >= 3:
        pub = db.query(AnapPublication).filter(AnapPublication.id == pub_id).first()
        if pub:
            pub.is_visible = False
            logger.warning(f"Publication {pub_id} masquée après {count} signalements.")
            
    db.commit()
    return {"success": True}

# ─────────────────────────────────────────────
# H. POST /api/publications/analyze-image
# ─────────────────────────────────────────────

@router.post("/analyze-image")
async def analyze_single_image(
    body: Dict[str, str], # { image: str, mimeType: str }
    current_user: User = Depends(get_current_user)
):
    b64 = body.get("image")
    mime = body.get("mimeType", "image/jpeg")
    if not b64: raise HTTPException(status_code=400, detail="Image manquante")
    
    res = await analyze_image(b64, mime)
    return res

# ─────────────────────────────────────────────
# I. POST /api/user/profile-photo
# ─────────────────────────────────────────────

@router.post("/user/profile-photo")
async def update_profile_photo(
    body: Dict[str, str], # { photo: str, mimeType: str }
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    b64 = body.get("photo")
    if not b64: raise HTTPException(status_code=400, detail="Photo manquante")
    
    # Validation basique
    url_path = save_base64_image(b64, UPLOAD_DIR_AVATARS, prefix=f"user_{current_user.id}")
    
    # Mise à jour dans la table users existante
    # On identifie la colonne profile_image_url (vue dans models/user.py)
    db.query(User).filter(User.id == current_user.id).update({"profile_image_url": url_path})
    db.commit()
    
    return {"success": True, "avatar_url": url_path}

# ─────────────────────────────────────────────
# INTERNAL MAPPING
# ─────────────────────────────────────────────

def _map_publication(p: AnapPublication, current_user: User, is_liked: bool) -> PublicationResponse:
    # Récupération de l'auteur depuis la relation (si chargée)
    author_name = "Utilisateur ANAP"
    author_avatar = None
    
    if hasattr(p, 'author') and p.author:
        author_name = p.author.full_name or p.author.username or author_name
        author_avatar = p.author.profile_image_url
    
    return PublicationResponse(
        id=p.id,
        author_id=p.author_id,
        author_name=author_name,
        author_avatar=author_avatar,
        text_content=p.text_content,
        content_type=p.content_type,
        analysis_score=p.analysis_score,
        analysis_verdict=p.analysis_verdict,
        images=[PublicationImageResponse(
            id=img.id, 
            image_path=img.image_path,
            image_analysis_score=img.image_analysis_score,
            image_analysis_verdict=img.image_analysis_verdict
        ) for img in p.images],
        is_confirmed_threat=p.is_confirmed_threat,
        likes_count=p.likes_count,
        created_at=p.created_at,
        is_liked_by_me=is_liked
    )

def _is_liked_by_me(p: AnapPublication, user: User, db: Session) -> bool:
    return db.query(AnapPublicationLike).filter(
        AnapPublicationLike.publication_id == p.id,
        AnapPublicationLike.user_id == user.id
    ).first() is not None
