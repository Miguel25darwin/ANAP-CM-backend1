"""
audit_service.py — ANAP-CM
Service de traçabilité anti-fraude pour les modifications de paramètres de sécurité.
Chaque changement de toggle de sécurité est :
  1. écrit dans logs/anap.log (immédiat)
  2. persisté dans la table security_audit_logs (DB)
"""
import logging
import os
from datetime import datetime
from sqlalchemy.orm import Session

# ── Logger dédié à l'audit ──────────────────────────────────────────────────
LOG_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs", "anap.log")

audit_logger = logging.getLogger("anap.audit")
if not audit_logger.handlers:
    audit_logger.setLevel(logging.INFO)
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    fh = logging.FileHandler(LOG_PATH, encoding="utf-8")
    fh.setFormatter(logging.Formatter("[%(asctime)s] [AUDIT] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
    audit_logger.addHandler(fh)
    audit_logger.propagate = False


# ── Champs considérés comme "sécurité critique" ────────────────────────────
SECURITY_FIELDS = {
    "sms_interception_enabled",
    "realtime_protection_enabled",
    "two_factor_enabled",
    "biometric_enabled",
}


def log_security_event(
    db: Session,
    user_id: int,
    field_name: str,
    old_value: bool | None,
    new_value: bool,
    ip_address: str | None = None,
) -> None:
    """
    Trace une modification d'un champ de sécurité.

    - Écrit dans le fichier log (synchrone, toujours exécuté)
    - Persiste en base de données (si la table existe)

    Args:
        db:           Session SQLAlchemy active
        user_id:      ID de l'utilisateur concerné
        field_name:   Nom du champ modifié (ex: 'sms_interception_enabled')
        old_value:    Ancienne valeur booléenne (None si inconnue)
        new_value:    Nouvelle valeur booléenne
        ip_address:   Adresse IP du client (extrait de request.client.host)
    """
    # 1. Log fichier (toujours)
    audit_logger.info(
        f"user_id={user_id} | field={field_name} | "
        f"{old_value} → {new_value} | ip={ip_address or 'unknown'}"
    )

    # 2. Persistance DB (importé ici pour éviter les imports circulaires)
    try:
        from models.security_audit import SecurityAuditLog  # noqa: PLC0415
        entry = SecurityAuditLog(
            user_id=user_id,
            field_name=field_name,
            old_value=old_value,
            new_value=new_value,
            ip_address=ip_address,
        )
        db.add(entry)
        # Ne pas commiter ici — le commit est fait par l'appelant après db.refresh(user)
    except Exception as exc:  # Table absente ou autre erreur : ne pas bloquer l'API
        audit_logger.warning(f"DB audit write failed: {exc}")
