from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, status, Request
from fastapi.exceptions import RequestValidationError
from sqlalchemy.orm import Session, selectinload
from typing import Any, Optional
import os
import shutil
import json
from core.database import get_db
from api.deps import get_current_user
from models.user import User
from schemas.user import UserResponse, UserUpdate, UserPasswordUpdate, UserSettingsResponse, UserProfileSynthesisResponse
from core.security import get_password_hash, verify_password
from services.audit_service import log_security_event, SECURITY_FIELDS

router = APIRouter()

@router.get("/profile", response_model=UserProfileSynthesisResponse)
async def read_user_profile(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Récupère le profil de l'utilisateur connecté avec synthèse d'activité"""
    # Re-charger l'utilisateur avec les relations pour l'efficacité
    user = db.query(User).filter(User.id == current_user.id).options(
        selectinload(User.posts),
        selectinload(User.analyses)
    ).first()
    
    base_url = str(request.base_url).rstrip("/")

    # Garantir que l'URL du profil est absolue
    profile_image_url = user.profile_image_url
    if profile_image_url and profile_image_url.startswith("/"):
        profile_image_url = f"{base_url}{profile_image_url}"

    # Préparation de la synthèse avec URLs absolues
    recent_posts = []
    sorted_posts = sorted(user.posts, key=lambda x: x.created_at, reverse=True)[:5]
    for p in sorted_posts:
        img_url = p.image_url
        if img_url and img_url.startswith("/"):
            img_url = f"{base_url}{img_url}"
        
        recent_posts.append({
            "id": p.id,
            "title": getattr(p, "title", "Publication"), # Fallback si titre absent
            "content": getattr(p, "caption", ""),
            "risk_level": getattr(p, "risk_level", "low"),
            "created_at": p.created_at,
            "image_url": img_url
        })

    recent_analyses = sorted(user.analyses, key=lambda x: x.created_at, reverse=True)[:5]
    
    return {
        **user.__dict__,
        "profile_image_url": profile_image_url,
        "posts_count": len(user.posts),
        "recent_posts": recent_posts,
        "recent_analyses": recent_analyses
    }



@router.get("/settings", response_model=UserSettingsResponse, operation_id="get_user_settings")
async def get_user_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Récupère les paramètres de sécurité de l'utilisateur connecté."""
    return {
        "two_factor_enabled":        getattr(current_user, 'two_factor_enabled', False),
        "biometric_enabled":         getattr(current_user, 'biometric_enabled', False),
        "is_public":                 getattr(current_user, 'is_public', True),
        "sms_interception_enabled":  getattr(current_user, 'sms_interception_enabled', False),
        "realtime_protection_enabled": getattr(current_user, 'realtime_protection_enabled', False),
        "notifications_enabled":     getattr(current_user, 'notifications_enabled', True)
    }

async def _handle_settings_update(
    request: Request,
    current_user: User,
    db: Session
):
    """Logique commune pour PUT/PATCH/POST /settings"""
    try:
        body = await request.json()
    except Exception:
        body = {}

    allowed_fields = [
        "sms_interception_enabled", "realtime_protection_enabled",
        "notifications_enabled", "two_factor_enabled", "biometric_enabled"
    ]
    client_ip = request.client.host if request.client else None

    for field in allowed_fields:
        if field in body:
            old_value = getattr(current_user, field, None)
            new_value = bool(body[field])
            setattr(current_user, field, new_value)
            if field in SECURITY_FIELDS and old_value != new_value:
                log_security_event(
                    db=db, user_id=current_user.id, field_name=field,
                    old_value=old_value, new_value=new_value, ip_address=client_ip,
                )

    db.add(current_user)
    db.commit()
    db.refresh(current_user)

    return {
        "two_factor_enabled":          getattr(current_user, 'two_factor_enabled', False),
        "biometric_enabled":           getattr(current_user, 'biometric_enabled', False),
        "is_public":                   getattr(current_user, 'is_public', True),
        "sms_interception_enabled":    getattr(current_user, 'sms_interception_enabled', False),
        "realtime_protection_enabled": getattr(current_user, 'realtime_protection_enabled', False),
        "notifications_enabled":       getattr(current_user, 'notifications_enabled', True)
    }

@router.put("/settings", response_model=UserSettingsResponse, operation_id="put_user_settings")
async def put_user_settings(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Met à jour les paramètres (PUT)"""
    return await _handle_settings_update(request, current_user, db)

@router.patch("/settings", response_model=UserSettingsResponse, operation_id="patch_user_settings")
async def patch_user_settings(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Met à jour les paramètres (PATCH)"""
    return await _handle_settings_update(request, current_user, db)

@router.post("/settings", response_model=UserSettingsResponse, operation_id="post_user_settings")
async def post_user_settings(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Met à jour les paramètres (POST — compatibilité mobile)"""
    return await _handle_settings_update(request, current_user, db)

@router.put("/profile", response_model=UserResponse)
async def update_user_profile(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
) -> Any:
    """Met à jour les informations du profil utilisateur"""
    try:
        # On tente de lire le JSON manuellement pour attraper l'erreur binaire avant Pydantic
        body = await request.body()
        try:
            data = json.loads(body)
        except UnicodeDecodeError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Erreur de décodage Unicode : vous envoyez probablement des données binaires (image ?) sur une route JSON. Utilisez /upload-avatar pour l'image."
            )
        except json.JSONDecodeError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Format JSON invalide."
            )

        # Validation via Pydantic après le check Unicode
        user_update = UserUpdate(**data)
        update_data = user_update.model_dump(exclude_unset=True)
        
        if "password" in update_data:
            update_data["hashed_password"] = get_password_hash(update_data["password"])
            del update_data["password"]
        
        for field, value in update_data.items():
            setattr(current_user, field, value)
        
        db.add(current_user)
        db.commit()
        db.refresh(current_user)
        return current_user

    except Exception as e:
        if isinstance(e, HTTPException):
            raise e
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(e)
        )

@router.put("/password", status_code=status.HTTP_200_OK)
async def update_user_password(
    password_data: UserPasswordUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
) -> Any:
    """Change le mot de passe de l'utilisateur"""
    if not verify_password(password_data.old_password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="L'ancien mot de passe est incorrect"
        )
    
    current_user.hashed_password = get_password_hash(password_data.new_password)
    db.add(current_user)
    db.commit()
    return {"message": "Mot de passe mis à jour avec succès"}

@router.post("/upload-avatar", response_model=UserResponse)
async def upload_avatar(
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
) -> Any:
    """Télécharge une image de profil pour l'utilisateur"""
    # Validation du type de fichier
    if not file.content_type.startswith("image/"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Le fichier doit être une image."
        )

    upload_dir = "static/avatars"
    if not os.path.exists(upload_dir):
        os.makedirs(upload_dir, exist_ok=True)
    
    file_extension = os.path.splitext(file.filename)[1]
    file_name = f"user_{current_user.id}{file_extension}"
    file_path = os.path.join(upload_dir, file_name)
    
    # Sauvegarde sécurisée
    try:
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erreur lors de la sauvegarde de l'image : {str(e)}"
        )
    
    # Construction de l'URL complète
    base_url = str(request.base_url).rstrip("/")
    full_url = f"{base_url}/static/avatars/{file_name}"
    
    # Mise à jour de l'URL dans la base de données (Persistance Senior)
    current_user.profile_image_url = full_url
    db.add(current_user)
    db.commit()
    db.refresh(current_user)
    
    # Log terminal pour vérification Kali
    print(f"✅ Image enregistrée en DB pour {current_user.username} : {full_url}")
    
    return current_user
