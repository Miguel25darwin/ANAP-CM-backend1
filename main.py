import os
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
# MODIFICATION : On retire "app." devant les imports
from core.config import settings
from core.database import engine, Base

# MODIFICATION : On retire "app."
from models import user, scam, feed 

# MODIFICATION : On retire "app."
from api.v1.endpoints import auth, users, social
from api.v1.analysis.routes import router as analysis_router
from api.v1.feed.routes import router as feed_router
from api.v1.notification.routes import router as notification_router
from api.v1.Quizz.routes import router as quizz_router
from api.v1.endpoints import scams as scams_router
from api.v1.endpoints import chat as chat_router

from api.v1.endpoints import admin
from api.v1.payement.routes import router as payment_router

from sqlalchemy import text
# Initialisation de la base de données (Sécurisée)
try:
    # 1. Création des tables standard
    Base.metadata.create_all(bind=engine)
    
    # 2. Migration manuelle pour phone_number et email (Expert Senior)
    with engine.connect() as conn:
        conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_number VARCHAR;"))
        conn.execute(text("ALTER TABLE users ALTER COLUMN email DROP NOT NULL;"))
        conn.commit()
    print("✅ Migration de la base de données réussie (phone_number & email nullable).")
except Exception as e:
    print(f"⚠️ Avertissement lors de la création ou migration des tables : {e}")

def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version="1.0.0",
        description="ANAP-CM – Application Nationale Anti-Phishing & Scam (Cameroun)"
    )

    # --- MONTAGE DES DOSSIERS STATIQUES ---
    for folder in ["static", "static/avatars", "static/posts"]:
        if not os.path.exists(folder):
            os.makedirs(folder, exist_ok=True)
    app.mount("/static", StaticFiles(directory="static"), name="static")

    # --- CONFIGURATION CORS OUVERTE (Mission Radical Sync) ---
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "*"], 
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # --- API v1 : Inclusion des routeurs ---
    app.include_router(auth.router, prefix="/api/v1/auth", tags=["Authentification"])
    app.include_router(users.router, prefix="/api/v1/user", tags=["Users Profile"])
    
    # Unified Analysis Routing (Expert Senior)
    # 1. New standardized prefix
    app.include_router(analysis_router, prefix="/api/v1/analyze", tags=["Security Analysis"])
    # 2. Legacy alias /api/v1/analysis/url
    app.include_router(analysis_router, prefix="/api/v1/analysis", tags=["Security Analysis (Legacy)"])
    # 3. Direct alias /api/v1/url (For specific mobile app calls)
    app.include_router(analysis_router, prefix="/api/v1", tags=["Security Analysis (Aliases)"])
    app.include_router(scams_router.router, prefix="/api/v1/scams", tags=["Scams Analysis"])
    app.include_router(chat_router.router, prefix="/api/v1/chat", tags=["Chatbot IA"])
    app.include_router(feed_router, prefix="/api/v1/feed", tags=["Cyber Feed"])
    app.include_router(social.router, prefix="/api/v1/social", tags=["Social Flow"])
    app.include_router(notification_router, prefix="/api/v1/notifications", tags=["Notifications"])
    app.include_router(quizz_router, prefix="/api/v1/quizz", tags=["Challenges & Quizz"])

    app.include_router(admin.router, prefix="/api/v1/admin", tags=["ADMIN Panel"])
    app.include_router(payment_router, prefix="/api/v1", tags=["Paiements"])

    # ANAP-CM Mobile endpoints — @MIGuel25
    from api.v1.mobile.routes import router as mobile_router
    app.include_router(mobile_router, prefix="/api", tags=["Mobile"])

    # ANAP-CM Publications — @MIGuel25
    from api.v1.publications.routes import router as publications_router
    app.include_router(publications_router, tags=["Publications"])

    # ANAP-CM Onboarding — @MIGuel25 (Fix 404)
    from api.v1.onboarding.routes import router as onboarding_router
    app.include_router(onboarding_router)

    @app.get("/", tags=["Health Check"])
    def root():
        return {
            "status": "OK",
            "service": "ANAP-CM Backend",
            "version": "1.0.0",
            "country": "Cameroun"
        }

    return app

app = create_app()
