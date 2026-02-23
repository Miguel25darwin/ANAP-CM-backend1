from sqlalchemy import Column, Integer, String, Boolean, DateTime
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from core.database import Base

# Exemple de ce que tu as probablement
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=True) # Ajoute cette ligne !
    email = Column(String, unique=True, index=True, nullable=False)
    phone = Column(String, unique=True, index=True, nullable=True) # Nouveau champ
    full_name = Column(String, nullable=True) # Ajouté pour correspondre au frontend
    hashed_password = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    is_admin = Column(Boolean, default=False)
    points = Column(Integer, default=0)
   
    # Système de points et grades
    is_premium = Column(Boolean, default=False)
    role = Column(String, default="user") # user, admin
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    posts = relationship("ScamsFeed", back_populates="author")
