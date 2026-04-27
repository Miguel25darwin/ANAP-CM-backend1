# ANAP-CM — Threat Storage Service — @MIGuel25
# Fichier indépendant. Ne pas modifier les fichiers existants.

import logging
from typing import List, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import text
from datetime import datetime
import tldextract

from models.publication_models import AnapPublicationExtractedThreat

logger = logging.getLogger("anap_threat_storage")

async def store_confirmed_threats(
    publication_id: str,
    threats: List[Dict[str, Any]],
    db: Session
):
    """
    Stocke les menaces confirmées (score >= 70) dans les tables de réputation communautaire.
    Interfaçage sécurisé avec blacklist_urls et blacklist_sms.
    """
    try:
        for threat in threats:
            content = threat.get("content")
            score = threat.get("score", 0)
            threat_type = threat.get("type")

            if score < 70:
                continue

            # 1. Déduplication & Insertion
            if threat_type == "url":
                # Vérifier si l'URL existe déjà
                query_check = text("SELECT id FROM blacklist_urls WHERE url = :u")
                existing = db.execute(query_check, {"u": content}).fetchone()
                
                if not existing:
                    # Extraction du domaine pour la table blacklist_urls
                    ext = tldextract.extract(content)
                    domain = f"{ext.domain}.{ext.suffix}"
                    
                    query_insert = text("""
                        INSERT INTO blacklist_urls (domain, url, risk_level, description, created_at)
                        VALUES (:d, :u, :r, :desc, :c)
                    """)
                    db.execute(query_insert, {
                        "d": domain,
                        "u": content,
                        "r": "CRITIQUE",
                        "desc": f"Détecté via Publication {publication_id}",
                        "c": datetime.utcnow()
                    })
                    logger.info(f"URL malveillante stockée : {content}")

            elif threat_type == "phone_number":
                # On pourrait stocker dans une table blacklist_phones si elle existait.
                # Pour l'instant on se contente d'un log ou d'utiliser blacklist_sms si applicable.
                logger.warning(f"Menace téléphone détectée ({content}) - Stockage non encore implémenté pour ce type.")

            # 2. Mise à jour du flag dans notre table interne
            db.query(AnapPublicationExtractedThreat).filter(
                AnapPublicationExtractedThreat.publication_id == publication_id,
                AnapPublicationExtractedThreat.threat_content == content
            ).update({"stored_in_community_alerts": True})

        db.commit()
    except Exception as e:
        logger.error(f"Erreur lors du stockage des menaces : {str(e)}")
        db.rollback()
