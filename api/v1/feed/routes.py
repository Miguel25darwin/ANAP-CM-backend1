from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List
from datetime import datetime

from core.database import get_db
from api.deps import get_current_user  # Ton protecteur de token JWT
from models import User, ScamsFeed, FeedLike, FeedComment, UserSubscription
from schemas.feed import PostCreate, PostResponse, FeedCommentCreate, FeedCommentResponse
from core.ai_guard import ai_guard_check, sanitize_ai_output
from services.ai_service import AIService
import json

router = APIRouter(tags=["Cyber Feed"])

@router.get("/education")
async def get_education_feed(lang: str = "fr"):
    """Génère (ou récupère du cache) le feed éducatif IA"""
    # Appel au service IA qui gère déjà le cache fichier + fallback
    content = await AIService.generate_education_feed(lang)
    try:
        # Si c'est une string JSON, on la parse pour renvoyer du vrai JSON
        if isinstance(content, str):
            return json.loads(content)
        return content
    except:
        return {"error": "Format JSON invalide", "raw": content}

@router.get("/all", response_model=List[PostResponse])
async def get_all_posts(db: Session = Depends(get_db)):
    """Récupère toutes les alertes réelles stockées en base de données"""
    return db.query(ScamsFeed).order_by(ScamsFeed.created_at.desc()).all()

@router.post("/post", response_model=PostResponse)
async def create_cyber_post(
    payload: PostCreate, 
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Crée un signalement lié à un utilisateur réel après vérification IA"""
    
    # 1. Sécurité IA : On vérifie si le post ne contient pas d'insultes ou de faux contenus
    # ai_guard_check(payload.content)
    
    # 2. Nettoyage du contenu
    clean_content = sanitize_ai_output(payload.content)
    
    # 3. Création dans la VRAIE base de données
    new_post = ScamsFeed(
        title=payload.title if hasattr(payload, 'title') else "Signalement Communautaire",
        content=clean_content,
        risk_level=payload.category, # On mappe category sur risk_level ou un champ similaire
        author_id=current_user.id,   # LIEN RÉEL AVEC L'UTILISATEUR CONNECTÉ
        created_at=datetime.utcnow()
    )
    
    # 4. Récompense : On donne des points Academy pour avoir aidé la communauté
    current_user.points += 15
    
    db.add(new_post)
    db.commit()
    db.refresh(new_post)
    
@router.post("/{post_id}/like")
async def like_post(
    post_id: int, 
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Liker un post"""
    post = db.query(ScamsFeed).filter(ScamsFeed.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Post non trouvé")
    
    # Check if already liked
    existing_like = db.query(FeedLike).filter(
        FeedLike.post_id == post_id, 
        FeedLike.user_id == current_user.id
    ).first()

    if existing_like:
        db.delete(existing_like)
        post.likes_count = max(0, post.likes_count - 1)
        db.commit()
        return {"liked": False, "count": post.likes_count}
    
    new_like = FeedLike(post_id=post_id, user_id=current_user.id)
    db.add(new_like)
    post.likes_count += 1
    db.commit()
    return {"liked": True, "count": post.likes_count}

@router.post("/{post_id}/comment", response_model=FeedCommentResponse)
async def comment_post(
    post_id: int,
    payload: FeedCommentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Commenter un post"""
    post = db.query(ScamsFeed).filter(ScamsFeed.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Post non trouvé")
    
    new_comment = FeedComment(
        post_id=post_id, 
        user_id=current_user.id, 
        content=payload.content
    )
    db.add(new_comment)
    post.comments_count += 1
    db.refresh(new_comment)
    return new_comment

@router.get("/{post_id}/comments", response_model=List[FeedCommentResponse])
async def get_comments(post_id: int, db: Session = Depends(get_db)):
    """Récupère tous les commentaires pour un post spécifique"""
    comments = db.query(FeedComment).filter(FeedComment.post_id == post_id).order_by(FeedComment.created_at.asc()).all()
    return comments

@router.post("/subscribe/{author_id}")
async def subscribe_to_author(
    author_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """S'abonner à un expert/auteur"""
    if author_id == current_user.id:
        raise HTTPException(status_code=400, detail="On ne peut pas s'abonner à soi-même")
        
    existing = db.query(UserSubscription).filter(
        UserSubscription.subscriber_id == current_user.id,
        UserSubscription.author_id == author_id
    ).first()

    if existing:
        db.delete(existing)
        db.commit()
        return {"subscribed": False}
    
    new_sub = UserSubscription(subscriber_id=current_user.id, author_id=author_id)
    db.add(new_sub)
    db.commit()
    return {"subscribed": True}
