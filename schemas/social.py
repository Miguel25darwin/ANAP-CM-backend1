from typing import Optional, List
from pydantic import BaseModel
from datetime import datetime

class SocialCommentCreate(BaseModel):
    content: str
    
    class Config:
        from_attributes = True

class SocialCommentResponse(BaseModel):
    id: int
    content: str
    user_id: int
    created_at: datetime
    
    class Config:
        from_attributes = True

class PostCreate(BaseModel):
    caption: Optional[str] = None
    image_url: Optional[str] = None
    
    class Config:
        from_attributes = True

class PostResponse(BaseModel):
    id: int
    user_id: int
    author_name: Optional[str] = None
    caption: Optional[str] = None
    image_url: Optional[str] = None
    created_at: datetime
    likes_count: int
    is_liked_by_me: bool = False
    comments: List[SocialCommentResponse] = []

    class Config:
        from_attributes = True
