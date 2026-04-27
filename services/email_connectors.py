# ============================================================
# ANAP-CM — services/email/email_connectors.py — @MIGuel25
# Connecteurs Gmail (OAuth2), Outlook (Graph), IMAP
# NOUVEAU FICHIER — indépendant de l'existant
# ============================================================

import imaplib
import email as email_lib
import logging
import asyncio
from typing import List, Optional, Dict, Any
from datetime import datetime

logger = logging.getLogger("anap_cm.email_connectors")


# ── Gmail OAuth2 Connector ─────────────────────────────────

class GmailConnector:
    """
    Connexion à Gmail via OAuth2 + Gmail API v1.
    Ne stocke jamais le mot de passe de l'utilisateur.
    """

    SCOPES = [
        'https://www.googleapis.com/auth/gmail.readonly'
    ]

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        redirect_uri: str
    ):
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri

    def get_auth_url(self) -> str:
        """
        Génère l'URL de redirection OAuth2 Google.
        L'utilisateur clique sur ce lien pour autoriser ANAP-CM.
        """
        from google_auth_oauthlib.flow import Flow

        flow = Flow.from_client_config(
            {
                "web": {
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                    "token_uri": "https://oauth2.googleapis.com/token",
                    "redirect_uris": [self.redirect_uri]
                }
            },
            scopes=self.SCOPES
        )
        flow.redirect_uri = self.redirect_uri

        auth_url, state = flow.authorization_url(
            access_type='offline',
            prompt='consent'
        )
        return auth_url

    async def exchange_code_for_tokens(
        self,
        auth_code: str
    ) -> Dict[str, Any]:
        """
        Échange le code d'autorisation contre les tokens.
        Retourne access_token + refresh_token.
        """
        try:
            import httpx

            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.post(
                    "https://oauth2.googleapis.com/token",
                    data={
                        "code": auth_code,
                        "client_id": self.client_id,
                        "client_secret": self.client_secret,
                        "redirect_uri": self.redirect_uri,
                        "grant_type": "authorization_code"
                    }
                )

                if resp.status_code != 200:
                    raise Exception(
                        f"Google token exchange failed: {resp.text}"
                    )

                return resp.json()

        except Exception as e:
            logger.error(f"[Gmail] Token exchange error: {e}")
            raise

    async def fetch_emails(
        self,
        access_token: str,
        folder: str = "INBOX",
        count: int = 20
    ) -> List[str]:
        """
        Récupère les N derniers emails en texte brut.
        Retourne une liste de strings (emails bruts).
        """
        try:
            import httpx

            headers = {"Authorization": f"Bearer {access_token}"}

            async with httpx.AsyncClient(timeout=30) as client:
                # 1. Lister les IDs des derniers emails
                resp = await client.get(
                    "https://gmail.googleapis.com/gmail/v1/users/me/messages",
                    headers=headers,
                    params={
                        "maxResults": count,
                        "labelIds": folder
                    }
                )

                if resp.status_code != 200:
                    raise Exception(f"Gmail API error: {resp.status_code}")

                messages = resp.json().get('messages', [])
                email_ids = [m['id'] for m in messages]

                # 2. Récupérer chaque email en format raw
                raw_emails = []
                for email_id in email_ids[:count]:
                    try:
                        msg_resp = await client.get(
                            f"https://gmail.googleapis.com/gmail/v1/"
                            f"users/me/messages/{email_id}",
                            headers=headers,
                            params={"format": "raw"}
                        )
                        if msg_resp.status_code == 200:
                            import base64
                            raw_b64 = msg_resp.json().get('raw', '')
                            # Décode le base64url
                            raw_bytes = base64.urlsafe_b64decode(
                                raw_b64 + '=='
                            )
                            raw_emails.append(
                                raw_bytes.decode('utf-8', errors='replace')
                            )
                    except Exception as e:
                        logger.warning(
                            f"[Gmail] Error fetching email {email_id}: {e}"
                        )
                        continue

                logger.info(
                    f"[Gmail] {len(raw_emails)} emails récupérés"
                )
                return raw_emails

        except Exception as e:
            logger.error(f"[Gmail] Fetch emails error: {e}")
            raise

    async def get_account_info(
        self,
        access_token: str
    ) -> Dict[str, Any]:
        """Récupère les infos du compte Gmail connecté"""
        try:
            import httpx

            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    "https://gmail.googleapis.com/gmail/v1/users/me/profile",
                    headers={"Authorization": f"Bearer {access_token}"}
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return {
                        "email": data.get('emailAddress'),
                        "total_emails": data.get('messagesTotal', 0),
                        "unread_count": data.get('threadsTotal', 0)
                    }
        except Exception as e:
            logger.error(f"[Gmail] Account info error: {e}")
        return {}


# ── IMAP Connector (Yahoo, Orange, etc.) ───────────────────

class IMAPConnector:
    """
    Connexion IMAP universelle.
    Compatible Gmail, Yahoo, Orange Mail, toute boîte IMAP.
    Utilise une connexion SSL/TLS — données chiffrées.
    """

    # Serveurs IMAP courants
    KNOWN_SERVERS = {
        'gmail.com':     ('imap.gmail.com', 993),
        'googlemail.com':('imap.gmail.com', 993),
        'yahoo.com':     ('imap.mail.yahoo.com', 993),
        'yahoo.fr':      ('imap.mail.yahoo.com', 993),
        'outlook.com':   ('outlook.office365.com', 993),
        'hotmail.com':   ('outlook.office365.com', 993),
        'live.com':      ('outlook.office365.com', 993),
        'orange.fr':     ('imap.orange.fr', 993),
        'orange.cm':     ('imap.orange.cm', 993),
        'sfr.fr':        ('imap.sfr.fr', 993),
        'laposte.net':   ('imap.laposte.net', 993),
    }

    def __init__(
        self,
        email_address: str,
        password: str,
        imap_server: Optional[str] = None,
        imap_port: int = 993
    ):
        self.email_address = email_address
        self.password = password

        # Auto-détecter le serveur si non spécifié
        domain = email_address.split('@')[-1].lower() \
            if '@' in email_address else ''
        if imap_server:
            self.imap_server = imap_server
            self.imap_port = imap_port
        elif domain in self.KNOWN_SERVERS:
            self.imap_server, self.imap_port = \
                self.KNOWN_SERVERS[domain]
        else:
            self.imap_server = f"imap.{domain}"
            self.imap_port = 993

    async def test_connection(self) -> Dict[str, Any]:
        """Teste la connexion sans récupérer d'emails"""
        try:
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None, self._connect_and_get_info
            )
            return {
                "connected": True,
                "email": self.email_address,
                "server": self.imap_server,
                **result
            }
        except Exception as e:
            return {
                "connected": False,
                "error": str(e),
                "email": self.email_address
            }

    def _connect_and_get_info(self) -> Dict[str, Any]:
        try:
            mail = imaplib.IMAP4_SSL(self.imap_server, self.imap_port)
            mail.login(self.email_address, self.password)
            mail.select('INBOX')

            # Compter les emails
            _, data = mail.search(None, 'ALL')
            total = len(data[0].split()) if data[0] else 0

            _, unread_data = mail.search(None, 'UNSEEN')
            unread = len(unread_data[0].split()) if unread_data[0] else 0

            mail.logout()

            return {
                "total_emails": total,
                "unread_count": unread
            }
        except imaplib.IMAP4.error as e:
            raise Exception(f"Authentification IMAP échouée : {str(e)}")

    async def fetch_emails(
        self,
        folder: str = "INBOX",
        count: int = 20,
        only_unread: bool = False
    ) -> List[str]:
        """
        Récupère les N derniers emails depuis IMAP.
        Retourne des strings d'emails bruts.
        """
        try:
            loop = asyncio.get_event_loop()
            raw_emails = await loop.run_in_executor(
                None,
                lambda: self._fetch_raw_emails(folder, count, only_unread)
            )
            logger.info(
                f"[IMAP] {len(raw_emails)} emails récupérés "
                f"depuis {self.imap_server}"
            )
            return raw_emails

        except Exception as e:
            logger.error(f"[IMAP] Fetch error: {e}")
            raise

    def _fetch_raw_emails(
        self,
        folder: str,
        count: int,
        only_unread: bool
    ) -> List[str]:
        """Connexion IMAP synchrone — exécutée dans un thread"""
        raw_emails = []

        try:
            mail = imaplib.IMAP4_SSL(self.imap_server, self.imap_port)
            mail.login(self.email_address, self.password)
            mail.select(folder)

            # Critère de recherche
            search_criteria = 'UNSEEN' if only_unread else 'ALL'
            _, data = mail.search(None, search_criteria)

            if not data[0]:
                mail.logout()
                return []

            email_ids = data[0].split()

            # Prendre les N plus récents (les derniers IDs)
            recent_ids = email_ids[-count:]

            for email_id in reversed(recent_ids):
                try:
                    _, msg_data = mail.fetch(email_id, '(RFC822)')
                    if msg_data and msg_data[0]:
                        raw_bytes = msg_data[0][1]
                        if isinstance(raw_bytes, bytes):
                            raw_emails.append(
                                raw_bytes.decode(
                                    'utf-8', errors='replace'
                                )
                            )
                except Exception as e:
                    logger.warning(
                        f"[IMAP] Error fetching email {email_id}: {e}"
                    )
                    continue

            mail.logout()

        except Exception as e:
            logger.error(f"[IMAP] Connection error: {e}")
            raise

        return raw_emails