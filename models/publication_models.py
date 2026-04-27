# ANAP-CM — Publication Models — @MIGuel25
# Fichier indépendant. Ne pas modifier les fichiers existants.

import uuid
from datetime import datetime
from sqlalchemy import Column, String, Integer, Boolean, Text, DateTime, ForeignKey, JSON, UniqueConstraint
from sqlalchemy.orm import relationship
from core.database import Base

def generate_uuid():
    return str(uuid.uuid4())

class AnapPublication(Base):
    """
    Table principale des publications ANAP-CM.
    Contient le contenu texte et les scores d'analyse globaux.
    """
    __tablename__ = "anap_pub_publications"

    id = Column(String, primary_key=True, default=generate_uuid, index=True)
    author_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    text_content = Column(Text, nullable=True)
    content_type = Column(String(50), nullable=False) # text | url | sms | call | image | mixed
    analysis_score = Column(Integer, default=0) # 0-100
    analysis_verdict = Column(String(20), default="SAFE") # SAFE | WARNING | DANGER
    analysis_details = Column(JSON, nullable=True)
    is_visible = Column(Boolean, default=True, index=True)
    is_confirmed_threat = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, nullable=True, onupdate=datetime.utcnow)
    likes_count = Column(Integer, default=0)
    shares_count = Column(Integer, default=0)

    author = relationship("User", foreign_keys=[author_id])
    images = relationship("AnapPublicationImage", back_populates="publication", cascade="all, delete-orphan")
    threats = relationship("AnapPublicationExtractedThreat", back_populates="publication", cascade="all, delete-orphan")
    likes = relationship("AnapPublicationLike", back_populates="publication", cascade="all, delete-orphan")
    reports = relationship("AnapPublicationReport", back_populates="publication", cascade="all, delete-orphan")

class AnapPublicationImage(Base):
    """
    Images associées à une publication.
    """
    __tablename__ = "anap_pub_images"

    id = Column(String, primary_key=True, default=generate_uuid, index=True)
    publication_id = Column(String, ForeignKey("anap_pub_publications.id", ondelete="CASCADE"), nullable=False)
    image_path = Column(String, nullable=False)
    image_analysis_score = Column(Integer, nullable=True)
    image_analysis_verdict = Column(String(20), nullable=True)
    image_analysis_detail = Column(JSON, nullable=True)
    uploaded_at = Column(DateTime, default=datetime.utcnow)

    publication = relationship("AnapPublication", back_populates="images")

class AnapPublicationExtractedThreat(Base):
    """
    Menaces (URL, numéros, textes) extraites d'une publication (OCR ou analyse directe).
    """
    __tablename__ = "anap_pub_extracted_threats"

    id = Column(String, primary_key=True, default=generate_uuid, index=True)
    publication_id = Column(String, ForeignKey("anap_pub_publications.id", ondelete="CASCADE"), nullable=False)
    threat_type = Column(String(50), nullable=False) # url | phone_number | sms_text | image
    threat_content = Column(Text, nullable=False)
    analysis_score = Column(Integer, nullable=False)
    analysis_verdict = Column(String(20), nullable=False)
    analysis_detail = Column(JSON, nullable=True)
    stored_in_community_alerts = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    publication = relationship("AnapPublication", back_populates="threats")

class AnapPublicationLike(Base):
    """
    Likes des publications.
    """
    __tablename__ = "anap_pub_likes"

    id = Column(String, primary_key=True, default=generate_uuid, index=True)
    publication_id = Column(String, ForeignKey("anap_pub_publications.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (UniqueConstraint('publication_id', 'user_id', name='_pub_user_like_uc'),)

    publication = relationship("AnapPublication", back_populates="likes")

class AnapPublicationReport(Base):
    """
    Signalements de publications malveillantes ou inappropriées.
    """
    __tablename__ = "anap_pub_reports"

    id = Column(String, primary_key=True, default=generate_uuid, index=True)
    publication_id = Column(String, ForeignKey("anap_pub_publications.id", ondelete="CASCADE"), nullable=False)
    reported_by = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    reason = Column(String(50), nullable=False) # fake_news | inappropriate | spam | other
    created_at = Column(DateTime, default=datetime.utcnow)

    publication = relationship("AnapPublication", back_populates="reports")
