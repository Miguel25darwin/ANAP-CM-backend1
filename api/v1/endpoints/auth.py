from datetime import timedelta
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Body, Request, Form
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from core.database import get_db
from models import User
from core.security import verify_password, get_password_hash, create_access_token
from core.config import settings
from schemas.user import UserCreate, UserLogin

router = APIRouter()

class OAuth2PasswordRequestFormPolyglot:
    """Dépendance personnalisée pour Swagger (Visibility) + JSON (Flexibility)"""
    def __init__(
        self,
        username: Optional[str] = Form(None),
        password: Optional[str] = Form(None),
        grant_type: Optional[str] = Form(None),
        scope: str = Form(""),
        client_id: Optional[str] = Form(None),
        client_secret: Optional[str] = Form(None),
    ):
        self.username = username
        self.password = password
        self.grant_type = grant_type
        self.scopes = scope.split()
        self.client_id = client_id
        self.client_secret = client_secret

@router.post("/login/access-token")
async def login_access_token(
    request: Request,
    db: Session = Depends(get_db),
    form_data: OAuth2PasswordRequestFormPolyglot = Depends()
):
    """Connexion Définitive : Swagger UI (Visible) + Website (JSON)"""
    email = None
    password = None

    # 1. Vérifier si les données sont dans le Formulaire (Swagger)
    if form_data.username and form_data.password:
        email = form_data.username
        password = form_data.password
    else:
        # 2. Sinon, tenter de lire le JSON (Site Web)
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            try:
                data = await request.json()
                email = data.get("email") or data.get("username")
                password = data.get("password")
            except:
                pass

    if not email or not password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Identifiants manquants (email/téléphone et password requis)"
        )

    # Recherche l'utilisateur par EMAIL ou par TÉLÉPHONE
    user = db.query(User).filter(
        (User.email == email) | (User.phone == email)
    ).first()
    
    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email/Téléphone ou mot de passe incorrect",
        )
    
    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    return {
        "access_token": create_access_token(
            user.email, expires_delta=access_token_expires
        ),
        "token_type": "bearer",
    }

@router.post("/register")
async def register(
    db: Session = Depends(get_db),
    payload: UserCreate = Body(...)
):
    """Inscription via schéma explicite UserCreate"""
    # Vérification Email
    existing_email = db.query(User).filter(User.email == payload.email).first()
    if existing_email:
        raise HTTPException(status_code=400, detail="Cet email est déjà utilisé")
    
    # Vérification Téléphone (si fourni)
    if payload.phone:
        existing_phone = db.query(User).filter(User.phone == payload.phone).first()
        if existing_phone:
            raise HTTPException(status_code=400, detail="Ce numéro de téléphone est déjà utilisé")
    
    # Hachage explicite du mot de passe
    hashed_pass = get_password_hash(payload.password)
    
    new_user = User(
        email=payload.email,
        phone=payload.phone,
        full_name=payload.full_name,
        hashed_password=hashed_pass,
        is_active=True
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    return {"message": "Utilisateur créé avec succès", "user_id": new_user.id}
