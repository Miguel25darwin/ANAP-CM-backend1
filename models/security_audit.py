from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey
from sqlalchemy.sql import func
from core.database import Base


class SecurityAuditLog(Base):
    """Trace chaque modification d'état des paramètres de sécurité (conformité anti-fraude)."""
    __tablename__ = "security_audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    field_name = Column(String(100), nullable=False)      # e.g. 'sms_interception_enabled'
    old_value = Column(Boolean, nullable=True)
    new_value = Column(Boolean, nullable=False)
    ip_address = Column(String(45), nullable=True)        # supporte IPv4 et IPv6
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
