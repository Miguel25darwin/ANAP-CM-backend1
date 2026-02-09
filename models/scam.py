from sqlalchemy import Column, Integer, String, Text, DateTime
from sqlalchemy.sql import func
from core.database import Base

class Scam(Base):
    __tablename__ = "scams"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, unique=True, index=True)
    type = Column(String) 
    status = Column(String) 
    created_at = Column(DateTime(timezone=True), server_default=func.now())
