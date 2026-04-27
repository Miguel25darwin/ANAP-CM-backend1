from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, status, Request
from sqlalchemy.orm import Session, joinedload
from typing import List, Optional
import os
import shutil
from datetime import datetime

from core.database import get_db
from api.deps import get_current_user
from models import User, Post, SocialLike, SocialComment
from schemas.social import PostResponse, SocialCommentResponse

router = APIRouter(tags=["Social Flow"])

@router.post("/posts", response_model=PostResponse)
async def create_post(
    request: Request,
    file: UploadFile = File(...),
    caption: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Crée une publication avec une image"""
    if not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Seules les images sont autorisées")

    upload_dir = "static/posts"
    if not os.path.exists(upload_dir):
        os.makedirs(upload_dir, exist_ok=True)

    file_extension = os.path.splitext(file.filename)[1]
    file_name = f"post_{current_user.id}_{datetime.now().timestamp()}{file_extension}"
    file_path = os.path.join(upload_dir, file_name)

    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    base_url = str(request.base_url).rstrip("/")
    full_image_url = f"{base_url}/static/posts/{file_name}"

    new_post = Post(
        user_id=current_user.id,
        image_url=full_image_url,
        caption=caption,
        created_at=datetime.utcnow()
    )
    
    db.add(new_post)
    db.commit()
    db.refresh(new_post)
    
    return {
        **new_post.__dict__,
        "author_name": current_user.full_name or current_user.username,
        "likes_count": 0,
        "is_liked_by_me": False,
        "comments": []
    }

@router.get("/posts", response_model=List[PostResponse])
async def list_posts(
    request: Request, 
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user)
):
    """Récupère le flux social de tous les utilisateurs"""
    posts = db.query(Post).options(
        joinedload(Post.comments),
        joinedload(Post.author),
        joinedload(Post.likes)
    ).order_by(Post.created_at.desc()).all()
    
    base_url = str(request.base_url).rstrip("/")
    results = []
    for post in posts:
        # Assurer que l'URL est complète si elle commence par /static
        image_url = post.image_url
        if image_url and image_url.startswith("/"):
            image_url = f"{base_url}{image_url}"

        # Vérifier si l'utilisateur actuel a liké
        is_liked = False
        if current_user:
            is_liked = any(like.user_id == current_user.id for like in post.likes)

        results.append({
            "id": post.id,
            "user_id": post.user_id,
            "author_name": post.author.full_name or post.author.username if post.author else "Utilisateur inconnu",
            "image_url": image_url,
            "caption": post.caption,
            "created_at": post.created_at,
            "likes_count": len(post.likes),
            "is_liked_by_me": is_liked,
            "comments": post.comments
        })
    return results

@router.post("/posts/{post_id}/like")
async def toggle_like(
    post_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Like ou Unlike une publication (Toggle)"""
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Publication non trouvée")

    existing_like = db.query(SocialLike).filter(
        SocialLike.post_id == post_id,
        SocialLike.user_id == current_user.id
    ).first()

    if existing_like:
        db.delete(existing_like)
        db.commit()
        return {"liked": False, "likes_count": len(post.likes)}
    
    new_like = SocialLike(post_id=post_id, user_id=current_user.id)
    db.add(new_like)
    db.commit()
    # On recharge pour avoir le compte frais
    db.refresh(post)
    return {"liked": True, "likes_count": len(post.likes)}

@router.post("/posts/{post_id}/comment", response_model=SocialCommentResponse)
async def add_comment(
    post_id: int,
    content: str = Form(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Ajoute un commentaire à une publication"""
    post = db.query(Post).filter(Post.id == post_id).first()
    if not post:
        raise HTTPException(status_code=404, detail="Publication non trouvée")

    new_comment = SocialComment(
        post_id=post_id,
        user_id=current_user.id,
        content=content,
        created_at=datetime.utcnow()
    )
    db.add(new_comment)
    db.commit()
    db.refresh(new_comment)
    return new_comment
