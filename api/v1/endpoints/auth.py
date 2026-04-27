from datetime import timedelta
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Body, Request, Form
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import or_
from sqlalchemy.orm import Session
from core.database import get_db
from models import User
from core.security import verify_password, get_password_hash, create_access_token
from core.config import settings
from schemas.user import UserCreate, UserLogin

router = APIRouter()

@router.post("/login/access-token")
async def login_access_token(
    db: Session = Depends(get_db),
    form_data: OAuth2PasswordRequestForm = Depends()
):
    """Connexion Définitive : Email ou Téléphone (Standard OAuth2 pour Swagger)"""
    username = form_data.username
    password = form_data.password

    if not username or not password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Identifiants manquants"
        )

    # Gestion de la normalisation du téléphone (Spécificité Cameroun +237)
    username_alternatives = [username]
    if username.isdigit():
        if not username.startswith("+"):
            if len(username) == 9: # Format local: 6XXXXXXXX
                username_alternatives.append(f"+237{username}")
        elif username.startswith("+237"):
            username_alternatives.append(username[4:]) # Version sans indicatif

    # Recherche l'utilisateur par EMAIL ou par TÉLÉPHONE (Plusieurs formats)
    user = db.query(User).filter(
        or_(
            User.email == username,
            User.phone_number.in_(username_alternatives)
        )
    ).first()
    
    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Identifiants ou mot de passe incorrect",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    return {
        "access_token": create_access_token(
            user.id, expires_delta=access_token_expires
        ),
        "token_type": "bearer",
    }

@router.post("/register")
async def register(
    db: Session = Depends(get_db),
    payload: UserCreate = Body(...)
):
    """Inscription via email OU téléphone (Expert Senior)"""
    # 1. Vérification Email (si fourni)
    if payload.email:
        existing_email = db.query(User).filter(User.email == payload.email).first()
        if existing_email:
            raise HTTPException(status_code=400, detail="Cet email est déjà utilisé")
    
    # 2. Vérification Téléphone
    existing_phone = db.query(User).filter(User.phone_number == payload.phone_number).first()
    if existing_phone:
        raise HTTPException(status_code=400, detail="Ce numéro de téléphone est déjà utilisé")
    
    # 3. Génération d'un username par défaut si absent
    # On utilise le phone_number comme username par défaut si l'email manque
    default_username = payload.email.split("@")[0] if payload.email else payload.phone_number
    
    # Hachage du mot de passe
    hashed_pass = get_password_hash(payload.password)
    
    new_user = User(
        email=payload.email,
        phone_number=payload.phone_number,
        username=default_username,
        full_name=payload.full_name,
        hashed_password=hashed_pass,
        is_active=True
    )
    db.add(new_user)
    try:
        db.commit()
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=400, detail=f"Erreur lors de la création du compte (ID unique): {str(e)}")
        
    db.refresh(new_user)
    
    return {"message": "Utilisateur créé avec succès", "user_id": new_user.id}
