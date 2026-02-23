from typing import Optional
from pydantic import BaseModel
from datetime import datetime

class PostCreate(BaseModel):
    title: Optional[str] = "Signalement"
    content: str
    category: str # risk level

class FeedCommentCreate(BaseModel):
    content: str

class FeedCommentResponse(BaseModel):
    id: int
    content: str
    user_id: int
    created_at: datetime
    # On pourrait ajouter le nom de l'auteur ici si on joint avec User
    
    class Config:
        from_attributes = True

class PostResponse(BaseModel):
    id: int
    title: str
    content: str
    risk_level: str
    created_at: datetime
    author_id: int
    likes_count: int
    comments_count: int
    comments: Optional[list[FeedCommentResponse]] = []

    class Config:
        from_attributes = True
