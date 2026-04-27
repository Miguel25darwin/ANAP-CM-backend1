# ============================================================
# ANAP-CM — services/email/attachment_analyzer.py — @MIGuel25
# Analyse des pièces jointes : type réel, malware, macros, QR
# NOUVEAU FICHIER — indépendant de l'existant
# ============================================================

import io
import logging
import asyncio
import hashlib
from typing import List, Dict, Any, Optional

logger = logging.getLogger("anap_cm.attachment_analyzer")


class AttachmentResult:
    def __init__(self, filename: str):
        self.filename = filename
        self.declared_type: str = ""
        self.real_type: str = ""
        self.type_mismatch: bool = False
        self.has_malicious_macros: bool = False
        self.virustotal_hash_score: Optional[int] = None
        self.clamav_clean: bool = True
        self.has_qr_code: bool = False
        self.qr_code_url: Optional[str] = None
        self.is_dangerous: bool = False
        self.score_contribution: int = 0
        self.reasons: List[str] = []


# Extensions dangereuses connues
DANGEROUS_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.com', '.msi', '.vbs', '.vbe',
    '.js', '.jse', '.wsf', '.wsh', '.ps1', '.ps2',
    '.scr', '.pif', '.reg', '.dll', '.sys', '.drv',
    '.jar', '.class', '.py', '.sh', '.bash'
}

# Magic bytes des types de fichiers (premiers octets)
MAGIC_BYTES = {
    b'\x4d\x5a':                       'application/x-dosexec',   # EXE/DLL
    b'\x50\x4b\x03\x04':               'application/zip',          # ZIP/DOCX/XLSX
    b'\x25\x50\x44\x46':               'application/pdf',          # PDF
    b'\xd0\xcf\x11\xe0':               'application/msword',       # DOC/XLS/PPT old
    b'\x7f\x45\x4c\x46':               'application/x-elf',        # ELF Linux exec
    b'\xff\xfb':                        'audio/mpeg',               # MP3
    b'\x89\x50\x4e\x47':               'image/png',                # PNG
    b'\xff\xd8\xff':                    'image/jpeg',               # JPEG
    b'\x47\x49\x46\x38':               'image/gif',                # GIF
    b'\x52\x61\x72\x21':               'application/x-rar',        # RAR
    b'\x37\x7a\xbc\xaf\x27\x1c':       'application/x-7z-compressed', # 7Z
    b'\x1f\x8b':                        'application/gzip',         # GZ
}


class AttachmentAnalyzer:
    """
    Analyse les pièces jointes pour détecter :
    - Fichiers déguisés (extension ≠ type réel)
    - Malwares via ClamAV local
    - Hash connu malveillant via VirusTotal
    - Macros Office malveillantes
    - QR codes contenant des URLs dangereuses
    """

    def __init__(self, virustotal_api_key: Optional[str] = None):
        self.virustotal_api_key = virustotal_api_key
        self._clamav_available = False
        self._clamav_checked = False

    async def analyze_all(
        self,
        attachments: List[Dict[str, Any]]
    ) -> List[AttachmentResult]:
        """Analyse toutes les pièces jointes en parallèle"""
        if not attachments:
            return []

        tasks = [
            self._analyze_single(att)
            for att in attachments
        ]
        return await asyncio.gather(*tasks)

    async def _analyze_single(
        self,
        attachment: Dict[str, Any]
    ) -> AttachmentResult:
        """Analyse complète d'une pièce jointe"""
        result = AttachmentResult(attachment.get('filename', 'unknown'))
        result.declared_type = attachment.get('content_type', 'unknown')
        data: bytes = attachment.get('data', b'')
        extension = attachment.get('extension', '').lower()

        if not data:
            return result

        # 1. Détection du vrai type via magic bytes
        result.real_type = self._detect_real_type(data)

        # 2. Vérification concordance type/extension
        result.type_mismatch = self._check_type_mismatch(
            extension, result.real_type, result.declared_type
        )

        # 3. Extension dangereuse directe
        if f'.{extension}' in DANGEROUS_EXTENSIONS:
            result.is_dangerous = True
            result.reasons.append(
                f"Extension dangereuse : .{extension}"
            )
            result.score_contribution += 40

        # 4. Type mismatch (fichier déguisé)
        if result.type_mismatch:
            result.is_dangerous = True
            result.reasons.append(
                f"Fichier déguisé : déclaré {result.declared_type} "
                f"mais réellement {result.real_type}"
            )
            result.score_contribution += 35

        # Lancer analyses parallèles
        tasks = []

        # 5. ClamAV scan local
        tasks.append(self._scan_clamav(data, result))

        # 6. VirusTotal hash check
        sha256 = attachment.get('sha256') or \
            hashlib.sha256(data).hexdigest()
        tasks.append(self._check_virustotal_hash(sha256, result))

        # 7. Analyse macros Office
        if result.real_type in [
            'application/msword',
            'application/zip'  # DOCX/XLSX sont des ZIP
        ] or extension in ['doc', 'xls', 'ppt', 'docx', 'xlsm', 'xlsb']:
            tasks.append(self._analyze_office_macros(data, result))

        # 8. Détection QR codes (sur les images)
        if result.real_type.startswith('image/') or \
                extension in ['png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp']:
            tasks.append(self._detect_qr_code(data, result))

        await asyncio.gather(*tasks)

        # Score final
        result.score_contribution = min(result.score_contribution, 50)

        return result

    # ── Détection type réel ────────────────────────────────

    def _detect_real_type(self, data: bytes) -> str:
        """Détecte le vrai type via magic bytes"""
        # Vérifier les magic bytes
        for magic, mime in MAGIC_BYTES.items():
            if data[:len(magic)] == magic:
                return mime

        # Fallback : essayer python-magic si disponible
        try:
            import magic as pymagic
            return pymagic.from_buffer(data, mime=True)
        except Exception:
            pass

        return 'application/octet-stream'

    def _check_type_mismatch(
        self,
        extension: str,
        real_type: str,
        declared_type: str
    ) -> bool:
        """
        Détecte si l'extension ou le type déclaré
        ne correspond pas au type réel du fichier.
        C'est la signature d'un fichier déguisé.
        """
        # Map extension → type réel attendu (basé sur le vrai contenu)
        ext_real_type_map = {
            'pdf':   'application/pdf',
            'doc':   'application/msword',
            'docx':  'application/zip',
            'docm':  'application/zip',   # macro-enabled Word = ZIP
            'xls':   'application/msword',
            'xlsx':  'application/zip',
            'xlsm':  'application/zip',   # macro-enabled Excel = ZIP
            'xlsb':  'application/msword', # Excel Binary = OLE2
            'ppt':   'application/msword',
            'pptx':  'application/zip',
            'jpg':   'image/jpeg',
            'jpeg':  'image/jpeg',
            'png':   'image/png',
            'gif':   'image/gif',
            'zip':   'application/zip',
            'txt':   'text/',
        }

        # Map extension → MIME type déclaré attendu
        ext_declared_map = {
            'pdf':   ['application/pdf'],
            'doc':   ['application/msword', 'application/vnd.ms-word'],
            'docx':  ['application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
            'docm':  ['application/vnd.ms-word.document.macroenabled.12'],
            'xls':   ['application/vnd.ms-excel', 'application/msexcel'],
            'xlsx':  ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
            'xlsm':  ['application/vnd.ms-excel.sheet.macroenabled.12'],
            'ppt':   ['application/vnd.ms-powerpoint'],
            'pptx':  ['application/vnd.openxmlformats-officedocument.presentationml.presentation'],
            'jpg':   ['image/jpeg'],
            'jpeg':  ['image/jpeg'],
            'png':   ['image/png'],
            'gif':   ['image/gif'],
            'zip':   ['application/zip', 'application/x-zip-compressed'],
            'txt':   ['text/plain'],
        }

        # Vérifie si le real_type est un exécutable déguisé
        if 'x-dosexec' in real_type or 'x-elf' in real_type:
            if extension not in ['exe', 'dll', 'bat', 'com', 'bin']:
                return True

        # Vérifie si le real_type correspond à l'extension
        expected_real = ext_real_type_map.get(extension)
        if expected_real and not real_type.startswith(expected_real):
            # Exception: types OLE2 (doc/xls) peuvent être détectés comme msword ou zip
            if extension in ['xlsm', 'docm', 'docx', 'xlsx', 'pptx'] and real_type == 'application/zip':
                pass  # OK, fichiers Office modernes sont des ZIP
            else:
                return True

        # Vérifie si le type déclaré dans l'email correspond à l'extension
        expected_declared = ext_declared_map.get(extension)
        if expected_declared and declared_type not in expected_declared:
            return True

        return False

    # ── ClamAV ────────────────────────────────────────────

    async def _scan_clamav(
        self,
        data: bytes,
        result: AttachmentResult
    ) -> None:
        """Scan antivirus local via ClamAV"""
        try:
            if not await self._check_clamav():
                return

            import clamd
            loop = asyncio.get_event_loop()

            cd = clamd.ClamdUnixSocket()
            scan_result = await loop.run_in_executor(
                None,
                lambda: cd.instream(io.BytesIO(data))
            )

            if scan_result:
                status = scan_result.get('stream', ('OK', None))
                if status[0] == 'FOUND':
                    result.clamav_clean = False
                    result.is_dangerous = True
                    virus_name = status[1] or 'Unknown'
                    result.reasons.append(f"ClamAV : {virus_name}")
                    result.score_contribution += 50
                else:
                    result.clamav_clean = True

        except Exception as e:
            logger.debug(f"[Attachment] ClamAV non disponible: {e}")

    async def _check_clamav(self) -> bool:
        if self._clamav_checked:
            return self._clamav_available
        try:
            import clamd
            cd = clamd.ClamdUnixSocket()
            cd.ping()
            self._clamav_available = True
        except Exception:
            self._clamav_available = False
        self._clamav_checked = True
        return self._clamav_available

    # ── VirusTotal Hash ────────────────────────────────────

    async def _check_virustotal_hash(
        self,
        sha256: str,
        result: AttachmentResult
    ) -> None:
        """
        Vérifie le hash SHA256 du fichier contre VirusTotal.
        Ne soumet pas le fichier, seulement son hash
        (confidentialité garantie).
        """
        if not self.virustotal_api_key:
            return

        try:
            import httpx

            async with httpx.AsyncClient(timeout=10) as client:
                response = await client.get(
                    f"https://www.virustotal.com/api/v3/files/{sha256}",
                    headers={"x-apikey": self.virustotal_api_key}
                )

                if response.status_code == 200:
                    data = response.json()
                    stats = data.get('data', {}).get(
                        'attributes', {}
                    ).get('last_analysis_stats', {})

                    malicious = stats.get('malicious', 0)
                    total = sum(stats.values()) or 1
                    result.virustotal_hash_score = malicious

                    if malicious > 0:
                        result.is_dangerous = True
                        result.reasons.append(
                            f"VirusTotal : {malicious}/{total} "
                            f"antivirus signalent ce fichier"
                        )
                        result.score_contribution += min(malicious * 5, 45)

                elif response.status_code == 404:
                    # Hash inconnu de VirusTotal → pas d'historique
                    pass

        except Exception as e:
            logger.debug(f"[Attachment] VirusTotal hash check error: {e}")

    # ── Macros Office ──────────────────────────────────────

    async def _analyze_office_macros(
        self,
        data: bytes,
        result: AttachmentResult
    ) -> None:
        """Détecte les macros VBA malveillantes dans les fichiers Office"""
        try:
            import oletools.olevba as olevba

            loop = asyncio.get_event_loop()

            def check_macros():
                try:
                    vba_parser = olevba.VBA_Parser(
                        'file.bin',
                        data=data
                    )
                    if vba_parser.detect_vba_macros():
                        results = vba_parser.analyze_macros()
                        for kw_type, kw, desc in results:
                            if kw_type in ['AutoExec', 'Suspicious',
                                           'IOC', 'Hex String']:
                                return True, desc
                    return False, None
                except Exception:
                    return False, None

            has_macros, detail = await loop.run_in_executor(
                None, check_macros
            )

            if has_macros:
                result.has_malicious_macros = True
                result.is_dangerous = True
                result.reasons.append(
                    f"Macros VBA suspectes détectées : {detail or 'AutoExec'}"
                )
                result.score_contribution += 40

        except ImportError:
            logger.debug("[Attachment] oletools non disponible")
        except Exception as e:
            logger.debug(f"[Attachment] Macros check error: {e}")

    # ── QR Code Detection ──────────────────────────────────

    async def _detect_qr_code(
        self,
        data: bytes,
        result: AttachmentResult
    ) -> None:
        """
        Détecte les QR codes dans les images.
        Les phishers utilisent des QR codes pour bypasser
        les filtres anti-spam qui ne lisent pas les images.
        """
        try:
            from PIL import Image
            from pyzbar import pyzbar

            loop = asyncio.get_event_loop()

            def decode_qr():
                img = Image.open(io.BytesIO(data))
                decoded = pyzbar.decode(img)
                for d in decoded:
                    if d.type in ['QRCODE', 'CODE128', 'CODE39']:
                        return d.data.decode('utf-8', errors='replace')
                return None

            qr_content = await loop.run_in_executor(None, decode_qr)

            if qr_content:
                result.has_qr_code = True
                result.qr_code_url = qr_content
                result.reasons.append(
                    f"QR code détecté contenant : {qr_content[:100]}"
                )
                # Le score de l'URL QR sera ajouté par le moteur URL
                result.score_contribution += 10

        except Exception as e:
            logger.debug(f"[Attachment] QR code detection error: {e}")