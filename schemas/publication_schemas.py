# ANAP-CM — Publication Schemas — @MIGuel25
# Fichier indépendant. Ne pas modifier les fichiers existants.

from datetime import datetime
from typing import List, Optional, Any
from uuid import UUID
from pydantic import BaseModel, Field, validator

# ─────────────────────────────────────────────
# REQUESTS
# ─────────────────────────────────────────────

class PublicationCreateRequest(BaseModel):
    text_content: Optional[str] = Field(None, max_length=1000)
    images: Optional[List[str]] = Field(None, max_length=3, description="Liste de base64")
    image_types: Optional[List[str]] = Field(None, max_length=3, description="MimeTypes")

    @validator("images")
    def validate_content_presence(cls, v, values):
        if not v and not values.get("text_content"):
            raise ValueError("Au moins du texte ou une image doit être présent.")
        return v

class PublicationAnalyzeRequest(BaseModel):
    text_content: Optional[str] = None
    images: Optional[List[str]] = None
    image_types: Optional[List[str]] = None

# ─────────────────────────────────────────────
# RESPONSES
# ─────────────────────────────────────────────

class AnalysisDetailItem(BaseModel):
    type: str
    content: str
    score: int
    reason: str

class PublicationAnalyzeResponse(BaseModel):
    global_score: int
    verdict: str
    details: List[AnalysisDetailItem]
    can_publish: bool
    requires_warning: bool

class PublicationImageResponse(BaseModel):
    id: UUID
    image_path: str
    image_analysis_score: Optional[int]
    image_analysis_verdict: Optional[str]

class PublicationResponse(BaseModel):
    id: str # UUID as string
    author_id: int
    author_name: str
    author_avatar: Optional[str]
    text_content: Optional[str]
    content_type: str
    analysis_score: int
    analysis_verdict: str
    images: List[PublicationImageResponse]
    is_confirmed_threat: bool
    likes_count: int
    created_at: datetime
    is_liked_by_me: bool

class FalsePositiveRequest(BaseModel):
    content: str
    type: str

class FalsePositiveResponse(BaseModel):
    success: bool
    message: str

class LikeResponse(BaseModel):
    liked: bool
    likes_count: int

class ReportRequest(BaseModel):
    reason: str
