# ============================================================
# ANAP-CM — services/email/email_parser.py — @MIGuel25
# Parsing complet d'un email brut en données analysables
# NOUVEAU FICHIER — indépendant de l'existant
# ============================================================

import email
import re
import hashlib
import logging
from email import policy
from email.header import decode_header
from typing import Optional, List, Dict, Any, Tuple
from datetime import datetime
from bs4 import BeautifulSoup
import html2text

logger = logging.getLogger("anap_cm.email_parser")


class ParsedEmail:
    """Représentation structurée d'un email parsé"""

    def __init__(self):
        self.message_id: Optional[str] = None
        self.subject: Optional[str] = None
        self.sender_email: Optional[str] = None
        self.sender_name: Optional[str] = None
        self.recipient: Optional[str] = None
        self.received_at: Optional[datetime] = None
        self.headers: Dict[str, str] = {}
        self.body_text: str = ""
        self.body_html: str = ""
        self.urls: List[str] = []
        self.attachments: List[Dict[str, Any]] = []
        self.raw_size_bytes: int = 0

        # Headers d'authentification bruts
        self.raw_spf_header: Optional[str] = None
        self.raw_dkim_header: Optional[str] = None
        self.raw_dmarc_header: Optional[str] = None
        self.received_spf: Optional[str] = None
        self.authentication_results: Optional[str] = None


class EmailParser:
    """
    Moteur de parsing d'emails.
    Extrait toutes les données nécessaires à l'analyse de sécurité.
    """

    # Regex universelle pour extraire les URLs
    URL_REGEX = re.compile(
        r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+'
        r'(?:/[^\s<>"\']*)?',
        re.IGNORECASE
    )

    # Regex email
    EMAIL_REGEX = re.compile(
        r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
        re.IGNORECASE
    )

    def parse_raw(self, raw_content: str) -> ParsedEmail:
        """
        Parse un email brut (string) en ParsedEmail structuré.
        Point d'entrée principal.
        """
        parsed = ParsedEmail()
        parsed.raw_size_bytes = len(raw_content.encode('utf-8', errors='replace'))

        try:
            msg = email.message_from_string(
                raw_content,
                policy=policy.default
            )
            self._extract_headers(msg, parsed)
            self._extract_body(msg, parsed)
            self._extract_urls(parsed)
            self._extract_attachments(msg, parsed)

        except Exception as e:
            logger.error(f"[Parser] Erreur parsing email: {e}")

        return parsed

    def parse_bytes(self, raw_bytes: bytes) -> ParsedEmail:
        """Parse un email en bytes (depuis IMAP)"""
        return self.parse_raw(
            raw_bytes.decode('utf-8', errors='replace')
        )

    # ── Extraction des headers ─────────────────────────────

    def _extract_headers(
        self,
        msg: email.message.Message,
        parsed: ParsedEmail
    ) -> None:

        # Sujet
        subject_raw = msg.get('Subject', '')
        parsed.subject = self._decode_header_value(subject_raw)

        # Expéditeur
        from_raw = msg.get('From', '')
        parsed.sender_name, parsed.sender_email = \
            self._parse_address(from_raw)

        # Destinataire
        to_raw = msg.get('To', '')
        _, parsed.recipient = self._parse_address(to_raw)

        # Date
        date_raw = msg.get('Date', '')
        parsed.received_at = self._parse_date(date_raw)

        # Message-ID
        parsed.message_id = msg.get('Message-ID', '')

        # Stocker tous les headers pour analyse SPF/DKIM/DMARC
        for key in msg.keys():
            parsed.headers[key.lower()] = str(msg[key] or '')

        # Headers d'authentification spécifiques
        parsed.received_spf = msg.get('Received-SPF', '')
        parsed.authentication_results = \
            msg.get('Authentication-Results', '')
        parsed.raw_dkim_header = \
            msg.get('DKIM-Signature', '')

    def _decode_header_value(self, value: str) -> str:
        """Décode les headers encodés (base64, quoted-printable)"""
        try:
            parts = decode_header(value)
            decoded = []
            for part, charset in parts:
                if isinstance(part, bytes):
                    decoded.append(
                        part.decode(charset or 'utf-8', errors='replace')
                    )
                else:
                    decoded.append(str(part))
            return ' '.join(decoded)
        except Exception:
            return value

    def _parse_address(self, raw: str) -> Tuple[Optional[str], str]:
        """
        Parse une adresse email du format "Nom <email@domain.com>"
        Retourne (nom, email)
        """
        if not raw:
            return None, ''

        # Format "Nom <email>"
        match = re.match(r'^(.*?)\s*<([^>]+)>', raw.strip())
        if match:
            name = match.group(1).strip().strip('"\'')
            email_addr = match.group(2).strip().lower()
            return name or None, email_addr

        # Format email seul
        emails = self.EMAIL_REGEX.findall(raw)
        if emails:
            return None, emails[0].lower()

        return None, raw.strip()

    def _parse_date(self, date_str: str) -> Optional[datetime]:
        """Parse la date de réception"""
        if not date_str:
            return None
        try:
            from email.utils import parsedate_to_datetime
            return parsedate_to_datetime(date_str)
        except Exception:
            return None

    # ── Extraction du corps ────────────────────────────────

    def _extract_body(
        self,
        msg: email.message.Message,
        parsed: ParsedEmail
    ) -> None:
        """Extrait le corps HTML et texte de l'email"""

        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                disposition = str(
                    part.get('Content-Disposition', '')
                )

                # Ignorer les pièces jointes ici
                if 'attachment' in disposition:
                    continue

                try:
                    payload = part.get_payload(decode=True)
                    if payload is None:
                        continue

                    charset = part.get_content_charset() or 'utf-8'
                    text = payload.decode(charset, errors='replace')

                    if content_type == 'text/html':
                        parsed.body_html += text
                    elif content_type == 'text/plain':
                        parsed.body_text += text

                except Exception as e:
                    logger.warning(f"[Parser] Erreur extraction body: {e}")
        else:
            try:
                payload = msg.get_payload(decode=True)
                if payload:
                    charset = msg.get_content_charset() or 'utf-8'
                    text = payload.decode(charset, errors='replace')
                    ct = msg.get_content_type()
                    if ct == 'text/html':
                        parsed.body_html = text
                    else:
                        parsed.body_text = text
            except Exception as e:
                logger.warning(f"[Parser] Erreur body simple: {e}")

        # Convertir HTML en texte propre si pas de texte brut
        if parsed.body_html and not parsed.body_text:
            try:
                soup = BeautifulSoup(parsed.body_html, 'lxml')
                h = html2text.HTML2Text()
                h.ignore_links = False
                parsed.body_text = h.handle(parsed.body_html)
            except Exception:
                try:
                    parsed.body_text = BeautifulSoup(
                        parsed.body_html, 'lxml'
                    ).get_text(separator=' ')
                except Exception:
                    pass

    # ── Extraction des URLs ────────────────────────────────

    def _extract_urls(self, parsed: ParsedEmail) -> None:
        """
        Extrait toutes les URLs depuis le texte ET le HTML.
        Déduplique et nettoie les URLs.
        """
        urls = set()

        # Depuis le texte brut
        for url in self.URL_REGEX.findall(parsed.body_text):
            urls.add(url.rstrip('.,;)"\'>'))

        # Depuis le HTML — inclut les href cachés
        if parsed.body_html:
            try:
                soup = BeautifulSoup(parsed.body_html, 'lxml')

                # Balises <a href="">
                for tag in soup.find_all('a', href=True):
                    href = tag['href'].strip()
                    if href.startswith('http'):
                        urls.add(href.rstrip('.,;)"\'>'))

                # Balises <img src="">
                for tag in soup.find_all('img', src=True):
                    src = tag['src'].strip()
                    if src.startswith('http'):
                        urls.add(src)

                # Attributs action des formulaires (phishing classique)
                for tag in soup.find_all('form', action=True):
                    action = tag['action'].strip()
                    if action.startswith('http'):
                        urls.add(action)

            except Exception as e:
                logger.warning(f"[Parser] Erreur extraction URLs HTML: {e}")

        parsed.urls = list(urls)[:50]  # max 50 URLs par email

    # ── Extraction pièces jointes ──────────────────────────

    def _extract_attachments(
        self,
        msg: email.message.Message,
        parsed: ParsedEmail
    ) -> None:
        """Extrait les métadonnées et données des pièces jointes"""

        if not msg.is_multipart():
            return

        for part in msg.walk():
            disposition = str(part.get('Content-Disposition', ''))

            if 'attachment' not in disposition:
                # Vérifier quand même si c'est une pièce jointe inline
                filename = part.get_filename()
                if not filename:
                    continue

            filename = part.get_filename() or 'unknown'
            filename = self._decode_header_value(filename)

            try:
                payload = part.get_payload(decode=True)
                if payload is None:
                    continue

                # Hash SHA256 pour VirusTotal
                sha256 = hashlib.sha256(payload).hexdigest()

                attachment = {
                    'filename': filename,
                    'content_type': part.get_content_type(),
                    'size_bytes': len(payload),
                    'sha256': sha256,
                    'data': payload,           # données brutes pour analyse
                    'extension': filename.rsplit('.', 1)[-1].lower()
                    if '.' in filename else ''
                }
                parsed.attachments.append(attachment)

            except Exception as e:
                logger.warning(
                    f"[Parser] Erreur extraction pièce jointe "
                    f"'{filename}': {e}"
                )