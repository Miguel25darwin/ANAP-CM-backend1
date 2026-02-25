from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
# MODIFICATION : On retire "app." devant les imports
from core.config import settings
from core.database import engine, Base

# MODIFICATION : On retire "app."
from models import user, scam, feed, history 

# MODIFICATION : On retire "app."
from api.v1.endpoints import auth
from api.v1.analysis.routes import router as analysis_router
from api.v1.feed.routes import router as feed_router
from api.v1.notification.routes import router as notification_router
from api.v1.Quizz.routes import router as quizz_router
from api.v1.endpoints import scams as scams_router
from api.v1.endpoints import chat as chat_router

from api.v1.endpoints import admin
from api.v1.payement.routes import router as payment_router

# Initialisation de la base de données
Base.metadata.create_all(bind=engine)

def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version="1.0.0",
        description="ANAP-CM – Application Nationale Anti-Phishing & Scam (Cameroun)"
    )

    # --- GARANTIE DES TABLES (Auto-Base) ---
    Base.metadata.create_all(bind=engine)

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
    app.include_router(analysis_router, prefix="/api/v1/analysis", tags=["Analysis"])
    app.include_router(scams_router.router, prefix="/api/v1/scams", tags=["Scams Analysis"])
    app.include_router(chat_router.router, prefix="/api/v1/chat", tags=["Chatbot IA"])
    app.include_router(feed_router, prefix="/api/v1/feed", tags=["Cyber Feed"])
    app.include_router(notification_router, prefix="/api/v1/notifications", tags=["Notifications"])
    app.include_router(quizz_router, prefix="/api/v1/quizz", tags=["Challenges & Quizz"])

    app.include_router(admin.router, prefix="/api/v1/admin", tags=["ADMIN Panel"])
    app.include_router(payment_router, prefix="/api/v1", tags=["Paiements"])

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
