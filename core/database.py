from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from core.config import settings
import os

# On récupère l'URL de base
SQLALCHEMY_DATABASE_URL = settings.DATABASE_URL

# --- AJOUT SÉCURITÉ DÉPLOIEMENT ---
# Si Render fournit une URL, on l'utilise en priorité et on corrige le préfixe
if os.getenv("DATABASE_URL"):
    SQLALCHEMY_DATABASE_URL = os.getenv("DATABASE_URL").replace("postgres://", "postgresql://", 1)
# ----------------------------------

# SQLite nécessite un argument spécifique pour le multithreading
connect_args = {"check_same_thread": False} if "sqlite" in SQLALCHEMY_DATABASE_URL else {}

engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args=connect_args
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()