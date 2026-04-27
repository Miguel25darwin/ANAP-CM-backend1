# ANAP-CM — Mobile Models — @MIGuel25
# Fichier indépendant de l'existant. Ne pas modifier les fichiers existants.

import uuid
from datetime import datetime

from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, JSON, ForeignKey
from sqlalchemy.sql import func

from core.database import Base


def generate_uuid() -> str:
    """Génère un UUID v4 sous forme de chaîne."""
    return str(uuid.uuid4())


class AnapMobileUserConsent(Base):
    """
    Consentement RGPD de l'utilisateur pour l'application mobile ANAP-CM.
    Upsert : un seul enregistrement par utilisateur.
    """
    __tablename__ = "anap_mobile_user_consents"

    id = Column(String, primary_key=True, default=generate_uuid, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    accepted = Column(Boolean, nullable=False, default=False)
    accepted_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    ip_address = Column(String, nullable=True)


class AnapMobileMonitoredApps(Base):
    """
    Application mobile surveillée par un utilisateur ANAP-CM.
    La liste est remplacée entièrement à chaque mise à jour.
    """
    __tablename__ = "anap_mobile_monitored_apps"

    id = Column(String, primary_key=True, default=generate_uuid, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    package_name = Column(String(255), nullable=False)
    app_name = Column(String(255), nullable=True)
    added_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AnapMobileAnticReport(Base):
    """
    Signalement transmis à l'ANTIC (Agence Nationale des TIC) par un utilisateur.
    Statuts : pending → sent → acknowledged
    """
    __tablename__ = "anap_mobile_antic_reports"

    id = Column(String, primary_key=True, default=generate_uuid, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    content_type = Column(String(50), nullable=False)   # url / sms / call
    content = Column(Text, nullable=False)
    verdict = Column(JSON, nullable=True)
    reported_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    status = Column(String(50), nullable=False, default="pending")  # pending / sent / acknowledged


class AnapMobileFalsePositive(Base):
    """
    Signalement d'un faux positif par un utilisateur.
    Si 3 utilisateurs distincts signalent le même contenu, un warning est loggé.
    """
    __tablename__ = "anap_mobile_false_positives"

    id = Column(String, primary_key=True, default=generate_uuid, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    content_type = Column(String(50), nullable=False)   # url / sms / call
    content = Column(Text, nullable=False)
    reported_at = Column(DateTime, nullable=False, default=datetime.utcnow)
