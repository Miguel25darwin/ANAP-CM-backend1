import os
from pydantic_settings import BaseSettings
from dotenv import load_dotenv

# Charge les variables d'environnement
load_dotenv()
# Essaie aussi de charger .env.key si présent (backup de l'utilisateur ?)
load_dotenv(".env.key")

class Settings(BaseSettings):
    APP_NAME: str = "ANAP-CM"
    API_V1_STR: str = "/api/v1"
    
    # Sécurité
    SECRET_KEY: str = os.getenv("SECRET_KEY", "changeme_in_production_please_!!!")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 30 # 30 jours (Expert / Mobile)
    ALGORITHM: str = "HS256"
    
    # Base de données
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./sql_app.db")
    
    # APIs Externes
    GOOGLE_API_KEY: str = os.getenv("GOOGLE_API_KEY", "")
    SAFE_BROWSING_API_KEY: str = os.getenv("SAFE_BROWSING_API_KEY", "")
    VT_API_KEY: str = os.getenv("VT_API_KEY", "")
    IPQS_API_KEY: str = os.getenv("IPQS_API_KEY", "")
    PHISHTANK_API_KEY: str = os.getenv("PHISHTANK_API_KEY", "")
    
    # Paiement (Simulation ou Réel)
    PAYMENT_API_KEY: str = os.getenv("PAYMENT_API_KEY", "")
    PAYMENT_SITE_ID: str = os.getenv("PAYMENT_SITE_ID", "")
    
    class Config:
        env_file = ".env"
        case_sensitive = True
        extra = "ignore"

settings = Settings()
