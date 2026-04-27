# ANAP-CM — Onboarding endpoints — @MIGuel25
# Nouveau fichier. Ne pas modifier les fichiers existants.

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime
import json

from core.database import get_db
from api.deps import get_current_user
from models.user import User
from models.mobile_models import AnapMobileUserConsent, AnapMobileMonitoredApps

router = APIRouter(prefix="/api/v1", tags=["Onboarding"])

# ── Schémas ──────────────────────────────────

class ConsentRequest(BaseModel):
    accepted: bool
    timestamp: Optional[int] = None

class MonitoredAppsRequest(BaseModel):
    packages: List[str]

# ── Endpoint A : politique de confidentialité ──

@router.get("/legal/privacy")
async def get_privacy_policy():
    """
    Retourne la politique de confidentialité ANAP-CM.
    Pas d'auth requise (accessible avant connexion).
    """
    return {
        "version": "1.0",
        "last_updated": "2025-01-01",
        "content": (
            "POLITIQUE DE CONFIDENTIALITÉ ANAP-CM\n\n"
            "1. COLLECTE DES DONNÉES\n"
            "ANAP-CM collecte uniquement les données nécessaires "
            "à la détection des fraudes numériques au Cameroun : "
            "numéros de téléphone, URLs et messages signalés volontairement.\n\n"
            "2. UTILISATION\n"
            "Vos données sont utilisées exclusivement pour analyser "
            "et détecter les menaces numériques. Elles ne sont jamais "
            "vendues ni partagées avec des tiers commerciaux.\n\n"
            "3. CONSERVATION\n"
            "Les données d'analyse sont conservées 12 mois "
            "puis supprimées automatiquement.\n\n"
            "4. VOS DROITS\n"
            "Vous pouvez demander la suppression de vos données "
            "à tout moment via l'application.\n\n"
            "5. CONTACT\n"
            "Pour toute question : contact@anapcm.cm\n"
            "ANTIC Cameroun — Loi N°2010/012 du 21 décembre 2010."
        )
    }

# ── Endpoint B : enregistrement du consentement ──

@router.post("/user/consent")
async def record_user_consent(
    body: ConsentRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Enregistre l'acceptation de la politique de confidentialité.
    Utilise la table anap_mobile_user_consents dédiée.
    """
    if not body.accepted:
        raise HTTPException(
            status_code=400,
            detail="Le consentement doit être accepté pour continuer"
        )
    
    # Mise à jour ou création du consentement
    consent = db.query(AnapMobileUserConsent).filter(
        AnapMobileUserConsent.user_id == current_user.id
    ).first()
    
    if consent:
        consent.accepted = True
        consent.accepted_at = datetime.utcnow()
    else:
        consent = AnapMobileUserConsent(
            user_id=current_user.id,
            accepted=True,
            accepted_at=datetime.utcnow()
        )
        db.add(consent)
    
    db.commit()
    
    return {
        "success": True,
        "message": "Consentement enregistré",
        "accepted_at": datetime.utcnow().isoformat()
    }

# ── Endpoint C : applications surveillées ──

@router.post("/user/monitored-apps")
async def save_monitored_apps(
    body: MonitoredAppsRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Sauvegarde la liste des apps surveillées.
    Utilise la table anap_mobile_monitored_apps dédiée.
    """
    if not body.packages:
        raise HTTPException(
            status_code=400,
            detail="Sélectionnez au moins une application"
        )
    
    # Nettoyage des anciennes entrées pour simplifier
    db.query(AnapMobileMonitoredApps).filter(
        AnapMobileMonitoredApps.user_id == current_user.id
    ).delete()
    
    # Ajout des nouvelles
    for pkg in body.packages:
        new_app = AnapMobileMonitoredApps(
            user_id=current_user.id,
            package_name=pkg,
            app_name=pkg.split(".")[-1].capitalize() # Nom simplifié
        )
        db.add(new_app)
    
    db.commit()
    
    return {
        "success": True,
        "monitored_count": len(body.packages),
        "packages": body.packages
    }

# ── Endpoint D : cache des règles locales (Fix 404) ──

@router.get("/cache/local-rules")
async def get_local_rules(
    current_user: User = Depends(get_current_user)
):
    """
    Retourne les règles de filtrage local pour le cache mobile ANAP-CM.
    Appelé au démarrage de l'app pour alimenter le moteur de détection offline.
    """
    import time

    # Liste statique de numéros blacklistés (Fallback CommunityAlerts)
    blacklisted_numbers = [
        "+237600000000",
        "+237699999999",
        "+237655555555"
    ]

    return {
        "blacklisted_numbers": blacklisted_numbers,

        "suspicious_keywords_fr": [
            "urgent", "votre compte", "bloqué", "vérification immédiate", 
            "gagnant", "transfert immédiat", "code secret", "mot de passe", 
            "expiré", "suspendu", "cliquez ici", "offre limitée", 
            "félicitations", "vous avez gagné", "envoyez", "recharge", "mobile money"
        ],

        "suspicious_keywords_en": [
            "winner", "claim now", "verify account", "suspended", 
            "click here", "limited time", "bank details", "send money", 
            "prize", "congratulations", "expired", "urgent action"
        ],

        "suspicious_keywords_camfranglais": [
            "feymania", "chop money", "send me", "mbourou", 
            "nyanga", "tara", "dash me", "flow me", "hustle", 
            "waka", "na scam", "na lie"
        ],

        "suspicious_regex": [
            "\\b(bit\\.ly|tinyurl\\.com|t\\.co|goo\\.gl|ow\\.ly|rb\\.gy)\\b",
            "\\b(6|2376)[0-9]{8}\\b",
            "(orange|mtn|camtel|nexttel).{0,30}(code|pin|mot de passe|password)",
            "\\b[0-9]{4,6}\\b.{0,20}(code|otp|secret|validation)",
            "(envoie[zr]?|send|transfert).{0,20}(fcfa|xaf|money|franc)"
        ],

        "last_updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "version": "1.0",
        "cache_ttl_seconds": 21600 # 6 heures
    }
