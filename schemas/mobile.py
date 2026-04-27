# ANAP-CM — Mobile Schemas (Pydantic) — @MIGuel25
# Fichier indépendant de l'existant. Ne pas modifier les fichiers existants.

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


# ─────────────────────────────────────────────
# A. POST /mobile/user/consent
# ─────────────────────────────────────────────

class ConsentRequest(BaseModel):
    """Corps de la requête de consentement RGPD."""
    accepted: bool = Field(..., description="Doit être True pour valider le consentement")
    timestamp: int = Field(..., description="Timestamp Unix de l'acceptation côté client")


class ConsentResponse(BaseModel):
    success: bool
    message: str


# ─────────────────────────────────────────────
# B. POST /mobile/user/monitored-apps
# ─────────────────────────────────────────────

class MonitoredAppsRequest(BaseModel):
    """Liste des packages d'applications à surveiller (remplace la liste existante)."""
    packages: List[str] = Field(
        ...,
        min_length=0,
        description="Liste des identifiants de packages Android (ex: com.facebook.katana)"
    )

    @field_validator("packages")
    @classmethod
    def validate_packages(cls, v: List[str]) -> List[str]:
        if len(v) > 500:
            raise ValueError("Maximum 500 applications surveillées par utilisateur")
        cleaned = []
        for pkg in v:
            pkg = pkg.strip()
            if len(pkg) > 255:
                raise ValueError(f"Nom de package trop long (max 255): {pkg[:30]}...")
            if pkg:
                cleaned.append(pkg)
        return cleaned


class MonitoredAppsResponse(BaseModel):
    success: bool
    monitored_count: int


# ─────────────────────────────────────────────
# D. POST /mobile/report/antic
# ─────────────────────────────────────────────

class AnticReportRequest(BaseModel):
    """Signalement d'un contenu suspect vers l'ANTIC."""
    content: str = Field(
        ...,
        min_length=1,
        max_length=5000,
        description="Contenu suspect (URL, SMS, numéro)"
    )
    type: str = Field(
        ...,
        pattern="^(url|sms|call)$",
        description="Type de contenu : url, sms, ou call"
    )
    verdict: Dict[str, Any] = Field(
        ...,
        description="Verdict JSON issu de l'analyse ANAP-CM"
    )


class AnticReportResponse(BaseModel):
    success: bool
    report_id: str


# ─────────────────────────────────────────────
# E. GET /mobile/legal/privacy
# ─────────────────────────────────────────────

class PrivacyPolicyResponse(BaseModel):
    version: str
    content: str
    last_updated: str


# ─────────────────────────────────────────────
# F. POST /mobile/report/false-positive
# ─────────────────────────────────────────────

class FalsePositiveRequest(BaseModel):
    """Signalement d'un faux positif par un utilisateur."""
    content: str = Field(
        ...,
        min_length=1,
        max_length=5000,
        description="Contenu incorrectement signalé comme suspect"
    )
    type: str = Field(
        ...,
        pattern="^(url|sms|call)$",
        description="Type de contenu : url, sms, ou call"
    )


class FalsePositiveResponse(BaseModel):
    success: bool
    message: str
