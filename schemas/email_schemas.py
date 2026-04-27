# ============================================================
# ANAP-CM — schemas/email_schemas.py — @MIGuel25
# Schémas Pydantic pour l'analyse d'emails
# NOUVEAU FICHIER — ne pas modifier les schemas existants
# ============================================================

from pydantic import BaseModel, EmailStr, Field, validator
from typing import Optional, List, Dict, Any
from enum import Enum
from datetime import datetime


class EmailProviderEnum(str, Enum):
    GMAIL    = "gmail"
    OUTLOOK  = "outlook"
    IMAP     = "imap"
    RAW      = "raw"        # contenu brut collé par l'utilisateur
    EML_FILE = "eml_file"   # fichier .eml uploadé


class ThreatLevelEnum(str, Enum):
    SAFE    = "SAFE"
    SUSPECT = "SUSPECT"
    PHISHING = "PHISHING"
    MALWARE  = "MALWARE"


# ── Requêtes entrantes ─────────────────────────────────────

class GmailConnectRequest(BaseModel):
    """Connexion OAuth2 Gmail — reçoit le code d'autorisation"""
    auth_code: str = Field(..., description="Code OAuth2 retourné par Google")
    redirect_uri: str = Field(..., description="URI de redirection déclarée dans GCP")


class OutlookConnectRequest(BaseModel):
    """Connexion OAuth2 Outlook via Microsoft Graph"""
    auth_code: str
    redirect_uri: str


class IMAPConnectRequest(BaseModel):
    """Connexion IMAP pour Yahoo, Orange, etc."""
    email: EmailStr
    password: str = Field(..., description="Mot de passe ou App Password")
    imap_server: str = Field(default="imap.gmail.com")
    imap_port: int = Field(default=993)


class RawEmailAnalyzeRequest(BaseModel):
    """Analyse directe d'un email collé/uploadé"""
    raw_content: Optional[str] = Field(
        None,
        max_length=1000000,
        description="Contenu brut de l'email (headers + body)"
    )
    base64_content: Optional[str] = Field(
        None,
        description="Contenu brut encodé en Base64 (plus robuste pour les caractères spéciaux)"
    )


class EmailAnalyzeByIdRequest(BaseModel):
    """Analyse d'un email depuis une boîte connectée"""
    provider: EmailProviderEnum
    email_id: str = Field(..., description="ID unique de l'email chez le provider")


class BulkEmailAnalyzeRequest(BaseModel):
    """Analyse en lot des N derniers emails"""
    provider: EmailProviderEnum
    count: int = Field(default=20, ge=1, le=100)
    folder: str = Field(default="INBOX")


# ── Résultats d'analyse ────────────────────────────────────

class SPFDKIMResult(BaseModel):
    """Résultat vérification authentification email"""
    spf_valid: bool
    dkim_valid: bool
    dmarc_valid: bool
    spoofing_detected: bool
    sender_domain: str
    declared_sender: str
    real_sender_ip: Optional[str]
    spf_detail: Optional[str]
    dkim_detail: Optional[str]
    dmarc_detail: Optional[str]
    score_contribution: int = Field(
        description="Points ajoutés au score global (0-40)"
    )


class URLThreatDetail(BaseModel):
    """Résultat analyse d'une URL extraite de l'email"""
    url: str
    is_malicious: bool
    virustotal_score: Optional[int]
    safebrowsing_flagged: bool
    phishtank_flagged: bool
    score_contribution: int


class AttachmentAnalysisResult(BaseModel):
    """Résultat analyse pièce jointe"""
    filename: str
    declared_type: str
    real_type: str
    type_mismatch: bool        # .pdf qui est en réalité .exe
    has_malicious_macros: bool # pour Word/Excel
    virustotal_hash_score: Optional[int]
    clamav_clean: bool
    has_qr_code: bool
    qr_code_url: Optional[str]
    is_dangerous: bool
    score_contribution: int


class NLPAnalysisResult(BaseModel):
    """Résultat analyse NLP du contenu textuel"""
    spam_probability: float        # 0.0 à 1.0
    phishing_probability: float    # 0.0 à 1.0
    urgency_detected: bool
    threat_detected: bool
    reward_promise_detected: bool
    impersonation_detected: bool
    impersonated_brand: Optional[str]
    suspicious_keywords: List[str]
    language_detected: str
    score_contribution: int


class EmailAnalysisResult(BaseModel):
    """Résultat complet de l'analyse d'un email"""
    # Identifiants
    analysis_id: str
    analyzed_at: datetime

    # Métadonnées email
    subject: Optional[str]
    sender_email: str
    sender_name: Optional[str]
    recipient: Optional[str]
    received_at: Optional[datetime]
    email_size_bytes: int

    # Résultats par moteur
    auth_result: SPFDKIMResult
    urls_found: List[URLThreatDetail]
    attachments_found: List[AttachmentAnalysisResult]
    nlp_result: NLPAnalysisResult

    # Score final
    global_score: int = Field(ge=0, le=100)
    threat_level: ThreatLevelEnum
    can_be_trusted: bool

    # Verdict humain généré
    verdict_summary: str
    recommended_action: str
    threat_indicators: List[str]

    # Stockage communautaire
    stored_in_community_alerts: bool = False


class EmailConnectionStatus(BaseModel):
    """Statut de connexion à une boîte mail"""
    provider: EmailProviderEnum
    connected: bool
    email_address: Optional[str]
    total_emails: Optional[int]
    unread_count: Optional[int]
    error_message: Optional[str]