# ANAP-CM — Mobile Router — @MIGuel25
# Fichier indépendant de l'existant. Ne pas modifier les fichiers existants.

import logging
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from sqlalchemy import func

from core.database import get_db
from api.deps import get_current_user
from models.user import User
from models.mobile_models import (
    AnapMobileUserConsent,
    AnapMobileMonitoredApps,
    AnapMobileAnticReport,
    AnapMobileFalsePositive
)
from schemas.mobile import (
    ConsentRequest, ConsentResponse,
    MonitoredAppsRequest, MonitoredAppsResponse,
    AnticReportRequest, AnticReportResponse,
    PrivacyPolicyResponse,
    FalsePositiveRequest, FalsePositiveResponse
)

logger = logging.getLogger("anap_mobile")

router = APIRouter()

# --- CACHE EN MÉMOIRE (Simple dict pour 60 minutes) ---
# NOTE: Dans un vrai prod, on utiliserait Redis/fastapi-cache2
_local_rules_cache = {
    "data": None,
    "expiry": datetime.min
}


# ─────────────────────────────────────────────
# A. POST /mobile/user/consent
# ─────────────────────────────────────────────

@router.post("/mobile/user/consent", response_model=ConsentResponse)
def register_consent(
    request: Request,
    body: ConsentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Enregistre ou met à jour le consentement RGPD de l'utilisateur.
    """
    if not body.accepted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Le consentement doit être accepté (accepted=true) pour utiliser les services mobiles."
        )

    # Upsert logic
    consent = db.query(AnapMobileUserConsent).filter(
        AnapMobileUserConsent.user_id == current_user.id
    ).first()

    if not consent:
        consent = AnapMobileUserConsent(
            user_id=current_user.id,
            accepted=True,
            accepted_at=datetime.utcnow(),
            ip_address=request.client.host if request.client else None
        )
        db.add(consent)
    else:
        consent.accepted = True
        consent.accepted_at = datetime.utcnow()
        consent.ip_address = request.client.host if request.client else None

    db.commit()
    logger.info(f"Consentement RGPD enregistré pour l'utilisateur {current_user.id}")

    return {"success": True, "message": "Consentement enregistré"}


# ─────────────────────────────────────────────
# B. POST /mobile/user/monitored-apps
# ─────────────────────────────────────────────

@router.post("/mobile/user/monitored-apps", response_model=MonitoredAppsResponse)
def update_monitored_apps(
    body: MonitoredAppsRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Remplace la liste des applications surveillées par l'utilisateur.
    """
    # Vérifier le consentement
    consent = db.query(AnapMobileUserConsent).filter(
        AnapMobileUserConsent.user_id == current_user.id,
        AnapMobileUserConsent.accepted == True
    ).first()

    if not consent:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Consentement non trouvé ou non accepté. Veuillez valider le consentement d'abord."
        )

    # Supprimer les anciennes entrées
    db.query(AnapMobileMonitoredApps).filter(
        AnapMobileMonitoredApps.user_id == current_user.id
    ).delete()

    # Insérer les nouvelles
    new_apps = [
        AnapMobileMonitoredApps(
            user_id=current_user.id,
            package_name=pkg
        )
        for pkg in body.packages
    ]
    db.add_all(new_apps)
    db.commit()

    return {"success": True, "monitored_count": len(new_apps)}


# ─────────────────────────────────────────────
# C. GET /mobile/cache/local-rules
# ─────────────────────────────────────────────

@router.get("/mobile/cache/local-rules")
def get_local_rules(
    current_user: User = Depends(get_current_user)
):
    """
    Retourne les règles de filtrage local pour le cache mobile (cache 60 min).
    """
    global _local_rules_cache
    now = datetime.utcnow()

    # Vérification du cache
    if _local_rules_cache["data"] and _local_rules_cache["expiry"] > now:
        return _local_rules_cache["data"]

    # Construction de la réponse (Données demandées par le Senior Engineer)
    # Note: community_alerts n'existant pas, listes statiques fournies + pattern vide
    rules = {
        "blacklisted_numbers": [],  # Evolutif
        "suspicious_keywords_fr": [
            "urgent", "votre compte", "bloqué", "vérification",
            "gagnant", "transfert immédiat", "mot de passe", "code secret"
        ],
        "suspicious_keywords_en": [
            "winner", "claim now", "verify account", "suspended",
            "click here", "limited time", "bank details"
        ],
        "suspicious_keywords_camfranglais": [
            "tara", "nyanga", "mbourou", "feymania", "chop money"
        ],
        "suspicious_regex": [
            "\\b(bit\\.ly|tinyurl\\.com|t\\.co|goo\\.gl)\\b",
            "\\b0[0-9]{8,9}\\b",
            "(orange|mtn|camtel).{0,20}(code|pin|mot de passe)"
        ],
        "last_updated": now.isoformat()
    }

    # Mise à jour du cache (60 minutes)
    _local_rules_cache = {
        "data": rules,
        "expiry": now + timedelta(minutes=60)
    }

    return rules


# ─────────────────────────────────────────────
# D. POST /mobile/report/antic
# ─────────────────────────────────────────────

@router.post("/mobile/report/antic", response_model=AnticReportResponse)
def report_to_antic(
    body: AnticReportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Enregistre un signalement pour transmission à l'ANTIC.
    """
    # Vérifier le consentement
    consent = db.query(AnapMobileUserConsent).filter(
        AnapMobileUserConsent.user_id == current_user.id,
        AnapMobileUserConsent.accepted == True
    ).first()

    if not consent:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Consentement requis pour signaler à l'ANTIC."
        )

    # Insertion
    report = AnapMobileAnticReport(
        user_id=current_user.id,
        content_type=body.type,
        content=body.content,
        verdict=body.verdict,
        status="pending"
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    logger.warning(f"[ANTIC] Nouveau signalement de {current_user.id} : {body.type}")

    return {"success": True, "report_id": report.id}


# ─────────────────────────────────────────────
# E. GET /mobile/legal/privacy
# ─────────────────────────────────────────────

@router.get("/mobile/legal/privacy", response_model=PrivacyPolicyResponse)
def get_privacy_policy():
    """
    Retourne la politique de confidentialité ANAP-CM.
    Accessible sans authentification.
    """
    try:
        with open("static/privacy_policy.txt", "r", encoding="utf-8") as f:
            content = f.read()
    except FileNotFoundError:
        content = "Politique de confidentialité ANAP-CM v1.0. Données protégées."

    return {
        "version": "1.0",
        "content": content,
        "last_updated": "2026-03-21"
    }


# ─────────────────────────────────────────────
# F. POST /mobile/report/false-positive
# ─────────────────────────────────────────────

@router.post("/mobile/report/false-positive", response_model=FalsePositiveResponse)
def report_false_positive(
    body: FalsePositiveRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Signale un faux positif.
    Alerte le système si 3 utilisateurs signalent le même contenu.
    """
    # Insertion
    fp = AnapMobileFalsePositive(
        user_id=current_user.id,
        content_type=body.type,
        content=body.content
    )
    db.add(fp)
    db.commit()

    # Vérification du seuil (3 signalements par utilisateurs différents)
    count = db.query(func.count(func.distinct(AnapMobileFalsePositive.user_id))).filter(
        AnapMobileFalsePositive.content == body.content
    ).scalar()

    if count >= 3:
        logger.warning(f"⚠️ [FAUX POSITIF] Alerte révision manuelle requise pour : {body.content[:50]}...")
        # Optionnel: print pour dev
        print(f"⚠️ ATTENTION : Contenu '{body.content[:20]}' signalé {count} fois comme faux positif !")

    return {"success": True, "message": "Signalement enregistré"}
