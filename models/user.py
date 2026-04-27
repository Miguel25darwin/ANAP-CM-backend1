from sqlalchemy import Column, Integer, String, Boolean, DateTime, Date, Text
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from core.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=True)
    email = Column(String, unique=True, index=True, nullable=True)
    phone_number = Column(String, unique=True, index=True, nullable=True)
    full_name = Column(String, nullable=True)
    hashed_password = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    is_admin = Column(Boolean, default=False)
    points = Column(Integer, default=0)
   
    # Système de points et grades
    is_premium = Column(Boolean, default=False)
    role = Column(String, default="user") # user, admin

    # Nouveaux champs de profil
    country = Column(String, nullable=True)
    city = Column(String, nullable=True)
    profession = Column(String, nullable=True)
    birth_date = Column(Date, nullable=True)
    bio = Column(Text, nullable=True)
    profile_image_url = Column(String, nullable=True)
    two_factor_enabled = Column(Boolean, default=False)
    biometric_enabled = Column(Boolean, default=False)
    is_public = Column(Boolean, default=True)
    
    # ANAP-CM Sécurité — @MIGuel25
    sms_interception_enabled = Column(Boolean, default=False, nullable=False)
    realtime_protection_enabled = Column(Boolean, default=False, nullable=False)
    notifications_enabled = Column(Boolean, default=True, nullable=False)
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    posts = relationship("ScamsFeed", back_populates="author")
