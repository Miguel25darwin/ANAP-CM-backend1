# ============================================================
# ANAP-CM — services/email/email_orchestrator.py — @MIGuel25
# Orchestrateur principal — coordonne tous les moteurs d'analyse
# Produit le verdict final ANAP-CM
# NOUVEAU FICHIER — indépendant de l'existant
# ============================================================

import asyncio
import logging
import uuid
from datetime import datetime
from typing import Optional, List, Dict, Any

from .email_parser import EmailParser, ParsedEmail
from .auth_verifier import EmailAuthVerifier
from .nlp_analyzer import EmailNLPAnalyzer
from .attachment_analyzer import AttachmentAnalyzer

logger = logging.getLogger("anap_cm.email_orchestrator")


class EmailOrchestrator:
    """
    Chef d'orchestre de l'analyse email ANAP-CM.

    Pipeline :
    1. Parsing de l'email brut
    2. Lancement en parallèle des 4 moteurs :
       → Authentification (SPF/DKIM/DMARC)
       → URLs extraites (réutilise le service URL existant)
       → NLP sur le contenu textuel
       → Pièces jointes
    3. Fusion pondérée des scores
    4. Génération du verdict humain
    5. Stockage dans community_alerts si menace confirmée
    """

    # Poids de chaque moteur dans le score final
    WEIGHTS = {
        'auth':        0.30,   # SPF/DKIM/DMARC — preuve la plus forte
        'urls':        0.30,   # URLs malveillantes
        'nlp':         0.25,   # Contenu textuel suspect
        'attachments': 0.15    # Pièces jointes
    }

    def __init__(
        self,
        virustotal_api_key: Optional[str] = None,
        safebrowsing_api_key: Optional[str] = None,
        phishtank_api_key: Optional[str] = None,
        ipqs_api_key: Optional[str] = None
    ):
        self.parser = EmailParser()
        self.auth_verifier = EmailAuthVerifier()
        self.nlp_analyzer = EmailNLPAnalyzer()
        self.attachment_analyzer = AttachmentAnalyzer(virustotal_api_key)

        self.virustotal_api_key = virustotal_api_key
        self.safebrowsing_api_key = safebrowsing_api_key
        self.phishtank_api_key = phishtank_api_key
        self.ipqs_api_key = ipqs_api_key

    async def analyze_raw_email(
        self,
        raw_content: str,
        store_threats: bool = True,
        db_session=None
    ) -> Dict[str, Any]:
        """
        Point d'entrée principal.
        Analyse un email brut et retourne le verdict complet ANAP-CM.
        """
        analysis_id = str(uuid.uuid4())
        started_at = datetime.utcnow()

        logger.info(f"[Orchestrator] Démarrage analyse {analysis_id}")

        # ── ÉTAPE 1 : Parsing ──────────────────────────────
        try:
            parsed: ParsedEmail = self.parser.parse_raw(raw_content)
        except Exception as e:
            logger.error(f"[Orchestrator] Parsing failed: {e}")
            return self._error_response(analysis_id, str(e))

        logger.info(
            f"[Orchestrator] Email parsé — "
            f"expéditeur: {parsed.sender_email} | "
            f"sujet: {parsed.subject[:50] if parsed.subject else 'N/A'} | "
            f"URLs: {len(parsed.urls)} | "
            f"pièces jointes: {len(parsed.attachments)}"
        )

        # ── ÉTAPE 2 : Analyses en parallèle ───────────────
        auth_task = asyncio.create_task(
            self.auth_verifier.verify(
                sender_email=parsed.sender_email or '',
                headers=parsed.headers,
                received_spf=parsed.received_spf,
                auth_results=parsed.authentication_results,
                dkim_signature=parsed.raw_dkim_header
            )
        )

        url_task = asyncio.create_task(
            self._analyze_urls(parsed.urls)
        )

        nlp_task = asyncio.create_task(
            self.nlp_analyzer.analyze(
                text=parsed.body_text,
                subject=parsed.subject,
                sender=parsed.sender_email
            )
        )

        attachment_task = asyncio.create_task(
            self.attachment_analyzer.analyze_all(parsed.attachments)
        )

        # Attendre tous les résultats
        auth_result, url_results, nlp_result, att_results = \
            await asyncio.gather(
                auth_task, url_task, nlp_task, attachment_task,
                return_exceptions=True
            )

        # Gérer les exceptions individuelles sans planter tout
        if isinstance(auth_result, Exception):
            logger.error(f"[Orchestrator] Auth error: {auth_result}")
            auth_result = None
        if isinstance(url_results, Exception):
            logger.error(f"[Orchestrator] URL error: {url_results}")
            url_results = []
        if isinstance(nlp_result, Exception):
            logger.error(f"[Orchestrator] NLP error: {nlp_result}")
            nlp_result = None
        if isinstance(att_results, Exception):
            logger.error(f"[Orchestrator] Attachment error: {att_results}")
            att_results = []

        # ── ÉTAPE 3 : Calcul du score global ──────────────
        global_score = self._compute_global_score(
            auth_result, url_results, nlp_result, att_results
        )

        # ── ÉTAPE 4 : Détermination du niveau de menace ───
        threat_level, can_trust = self._determine_threat_level(global_score)

        # ── ÉTAPE 5 : Génération du verdict humain ─────────
        verdict = self._generate_verdict(
            global_score, threat_level,
            auth_result, url_results, nlp_result, att_results,
            parsed
        )

        # ── ÉTAPE 6 : Stockage si menace confirmée ─────────
        stored = False
        if store_threats and global_score >= 50 and db_session:
            stored = await self._store_threats(
                analysis_id, parsed, global_score,
                url_results, att_results, db_session
            )

        # ── Résultat final ─────────────────────────────────
        duration_ms = int(
            (datetime.utcnow() - started_at).total_seconds() * 1000
        )
        logger.info(
            f"[Orchestrator] Analyse {analysis_id} terminée — "
            f"score: {global_score}/100 | "
            f"niveau: {threat_level} | "
            f"durée: {duration_ms}ms"
        )

        return {
            "analysis_id": analysis_id,
            "analyzed_at": started_at.isoformat(),
            "duration_ms": duration_ms,

            # Métadonnées email
            "email_metadata": {
                "subject": parsed.subject,
                "sender_email": parsed.sender_email,
                "sender_name": parsed.sender_name,
                "recipient": parsed.recipient,
                "received_at": parsed.received_at.isoformat()
                    if parsed.received_at else None,
                "email_size_bytes": parsed.raw_size_bytes,
                "urls_count": len(parsed.urls),
                "attachments_count": len(parsed.attachments)
            },

            # Résultats détaillés par moteur
            "auth_analysis": self._serialize_auth(auth_result),
            "url_analysis": url_results or [],
            "nlp_analysis": self._serialize_nlp(nlp_result),
            "attachment_analysis": self._serialize_attachments(att_results),

            # Score et verdict
            "global_score": global_score,
            "threat_level": threat_level,
            "can_be_trusted": can_trust,
            "verdict_summary": verdict["summary"],
            "recommended_action": verdict["action"],
            "threat_indicators": verdict["indicators"],

            # Stockage communautaire
            "stored_in_community_alerts": stored
        }

    # ── Analyse des URLs ───────────────────────────────────

    async def _analyze_urls(
        self,
        urls: List[str]
    ) -> List[Dict[str, Any]]:
        """
        Analyse chaque URL extraite de l'email.
        Réutilise les APIs déjà intégrées dans ANAP-CM.
        """
        if not urls:
            return []

        results = []

        # Limiter à 20 URLs max par email pour les APIs
        urls_to_analyze = urls[:20]

        async def analyze_one(url: str) -> Dict[str, Any]:
            result = {
                "url": url,
                "is_malicious": False,
                "virustotal_score": None,
                "safebrowsing_flagged": False,
                "phishtank_flagged": False,
                "ipqs_score": None,
                "score_contribution": 0,
                "reasons": []
            }

            tasks = []

            if self.virustotal_api_key:
                tasks.append(
                    self._check_virustotal_url(url, result)
                )
            if self.safebrowsing_api_key:
                tasks.append(
                    self._check_safebrowsing(url, result)
                )
            if self.phishtank_api_key:
                tasks.append(
                    self._check_phishtank(url, result)
                )
            if self.ipqs_api_key:
                tasks.append(
                    self._check_ipqs_url(url, result)
                )

            # Vérification locale rapide (URL shorteners suspects)
            self._check_url_local_rules(url, result)

            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

            result["score_contribution"] = min(
                result["score_contribution"], 40
            )
            return result

        # Analyser les URLs en parallèle (max 5 simultanément)
        semaphore = asyncio.Semaphore(5)

        async def analyze_with_semaphore(url):
            async with semaphore:
                return await analyze_one(url)

        results = await asyncio.gather(
            *[analyze_with_semaphore(url) for url in urls_to_analyze],
            return_exceptions=True
        )

        return [r for r in results if isinstance(r, dict)]

    def _check_url_local_rules(
        self,
        url: str,
        result: Dict[str, Any]
    ) -> None:
        """Vérifications locales rapides sans API"""
        import re

        # URL shorteners — masquent la vraie destination
        shorteners = [
            'bit.ly', 'tinyurl.com', 't.co', 'goo.gl',
            'ow.ly', 'rb.gy', 'is.gd', 'buff.ly', 'short.link',
            'tiny.cc', 'lnkd.in', 'adf.ly', 'bc.vc'
        ]
        for s in shorteners:
            if s in url.lower():
                result["reasons"].append(
                    f"URL raccourcie suspecte ({s})"
                )
                result["score_contribution"] += 10
                break

        # IP directe (au lieu d'un domaine)
        if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            result["reasons"].append("URL pointe directement vers une IP")
            result["is_malicious"] = True
            result["score_contribution"] += 20

        # Sous-domaine typosquat courant
        brand_typos = {
            'orange': ['0range', 'orrange', 'orangge'],
            'mtn': ['mtnn', 'm-tn', 'mtn-cm'],
            'paypal': ['paypa1', 'pay-pal', 'paypa-l'],
            'amazon': ['amaz0n', 'amazoon', 'arnazon']
        }
        for brand, typos in brand_typos.items():
            for typo in typos:
                if typo in url.lower():
                    result["reasons"].append(
                        f"Typosquat détecté : imitation de {brand}"
                    )
                    result["is_malicious"] = True
                    result["score_contribution"] += 25

    async def _check_virustotal_url(
        self,
        url: str,
        result: Dict[str, Any]
    ) -> None:
        try:
            import httpx, base64
            url_id = base64.urlsafe_b64encode(
                url.encode()
            ).rstrip(b'=').decode()

            async with httpx.AsyncClient(timeout=8) as client:
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers={"x-apikey": self.virustotal_api_key}
                )
                if resp.status_code == 200:
                    data = resp.json()
                    stats = data.get('data', {}).get(
                        'attributes', {}
                    ).get('last_analysis_stats', {})
                    malicious = stats.get('malicious', 0)
                    result["virustotal_score"] = malicious
                    if malicious > 0:
                        result["is_malicious"] = True
                        result["reasons"].append(
                            f"VirusTotal : {malicious} détections"
                        )
                        result["score_contribution"] += min(
                            malicious * 8, 35
                        )
        except Exception as e:
            logger.debug(f"[Orchestrator] VT URL error: {e}")

    async def _check_safebrowsing(
        self,
        url: str,
        result: Dict[str, Any]
    ) -> None:
        try:
            import httpx
            payload = {
                "client": {"clientId": "anapcm", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE", "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }
            async with httpx.AsyncClient(timeout=8) as client:
                resp = await client.post(
                    f"https://safebrowsing.googleapis.com/v4/threatMatches:find"
                    f"?key={self.safebrowsing_api_key}",
                    json=payload
                )
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get('matches'):
                        result["safebrowsing_flagged"] = True
                        result["is_malicious"] = True
                        threat = data['matches'][0].get(
                            'threatType', 'MALWARE'
                        )
                        result["reasons"].append(
                            f"Google SafeBrowsing : {threat}"
                        )
                        result["score_contribution"] += 35
        except Exception as e:
            logger.debug(f"[Orchestrator] SafeBrowsing error: {e}")

    async def _check_phishtank(
        self,
        url: str,
        result: Dict[str, Any]
    ) -> None:
        try:
            import httpx
            async with httpx.AsyncClient(timeout=8) as client:
                resp = await client.post(
                    "https://checkurl.phishtank.com/checkurl/",
                    data={
                        "url": url,
                        "format": "json",
                        "app_key": self.phishtank_api_key
                    }
                )
                if resp.status_code == 200:
                    data = resp.json()
                    in_db = data.get('results', {}).get('in_database', False)
                    is_phish = data.get('results', {}).get('valid', False)
                    if in_db and is_phish:
                        result["phishtank_flagged"] = True
                        result["is_malicious"] = True
                        result["reasons"].append("PhishTank : site de phishing confirmé")
                        result["score_contribution"] += 40
        except Exception as e:
            logger.debug(f"[Orchestrator] PhishTank error: {e}")

    async def _check_ipqs_url(
        self,
        url: str,
        result: Dict[str, Any]
    ) -> None:
        try:
            import httpx
            from urllib.parse import quote
            encoded_url = quote(url, safe='')
            async with httpx.AsyncClient(timeout=8) as client:
                resp = await client.get(
                    f"https://www.ipqualityscore.com/api/json/url/"
                    f"{self.ipqs_api_key}/{encoded_url}"
                )
                if resp.status_code == 200:
                    data = resp.json()
                    risk_score = data.get('risk_score', 0)
                    result["ipqs_score"] = risk_score
                    if data.get('phishing') or data.get('malware'):
                        result["is_malicious"] = True
                        result["reasons"].append(
                            f"IPQS : score de risque {risk_score}/100"
                        )
                        result["score_contribution"] += min(
                            risk_score // 3, 30
                        )
        except Exception as e:
            logger.debug(f"[Orchestrator] IPQS error: {e}")

    # ── Score global ───────────────────────────────────────

    def _compute_global_score(
        self,
        auth_result,
        url_results,
        nlp_result,
        att_results
    ) -> int:
        scores = {
            'auth': 0,
            'urls': 0,
            'nlp': 0,
            'attachments': 0
        }

        if auth_result and hasattr(auth_result, 'score_contribution'):
            scores['auth'] = auth_result.score_contribution

        if url_results:
            # Prendre la somme plafonnée plutôt que le max
            total_url_score = sum(
                r.get('score_contribution', 0)
                for r in url_results
                if isinstance(r, dict) and r.get('is_malicious')
            )
            scores['urls'] = min(total_url_score, 100)

        if nlp_result and hasattr(nlp_result, 'score_contribution'):
            scores['nlp'] = nlp_result.score_contribution
            # Bonus si impersonation détectée et score NLP < 40
            if getattr(nlp_result, 'impersonation_detected', False) and scores['nlp'] < 40:
                scores['nlp'] = min(scores['nlp'] + 15, 100)

        if att_results:
            dangerous_atts = [r for r in att_results
                              if hasattr(r, 'is_dangerous')
                              and r.is_dangerous]
            if dangerous_atts:
                max_att_score = max(
                    r.score_contribution for r in dangerous_atts
                )
                scores['attachments'] = max_att_score
            # Bonus pour macro-enabled files même si non marqués dangereux
            macro_atts = [r for r in att_results
                          if hasattr(r, 'filename')
                          and r.filename.lower().endswith(('.xlsm', '.docm', '.xlsb', '.pptm'))]
            if macro_atts and scores['attachments'] < 10:
                scores['attachments'] = max(scores['attachments'], 10)

        # Fusion pondérée
        weighted = sum(
            scores[k] * self.WEIGHTS[k]
            for k in self.WEIGHTS
        )

        # Bonus si plusieurs moteurs confirment (seuil abaissé à 15)
        confirming = sum(1 for v in scores.values() if v >= 15)
        if confirming >= 2:
            weighted = min(weighted * 1.3, 100)
        if confirming >= 3:
            weighted = min(weighted * 1.5, 100)

        return int(min(weighted, 100))

    def _determine_threat_level(
        self,
        score: int
    ):
        if score >= 70:
            return "PHISHING", False
        elif score >= 40:
            return "SUSPECT", True
        else:
            return "SAFE", True

    # ── Verdict humain ─────────────────────────────────────

    def _generate_verdict(
        self,
        score: int,
        threat_level: str,
        auth_result,
        url_results,
        nlp_result,
        att_results,
        parsed: ParsedEmail
    ) -> Dict[str, str]:

        indicators = []
        summary = ""
        action = ""

        # Collecter les indicateurs
        if auth_result:
            if not auth_result.spf_valid:
                indicators.append(
                    "SPF échoue — expéditeur non autorisé"
                )
            if not auth_result.dkim_valid:
                indicators.append("DKIM invalide — email potentiellement modifié")
            if auth_result.spoofing_detected:
                brand = parsed.sender_name or parsed.sender_email
                indicators.append(
                    f"Usurpation d'identité détectée — "
                    f"prétend être {brand}"
                )

        if url_results:
            mal_urls = [r for r in url_results
                        if isinstance(r, dict) and r.get('is_malicious')]
            if mal_urls:
                indicators.append(
                    f"{len(mal_urls)} lien(s) malveillant(s) détecté(s)"
                )

        if nlp_result:
            if nlp_result.urgency_detected:
                indicators.append("Urgence artificielle dans le message")
            if nlp_result.impersonation_detected:
                indicators.append(
                    f"Imitation de marque : {nlp_result.impersonated_brand}"
                )
            if nlp_result.reward_promise_detected:
                indicators.append("Promesse de gain ou d'héritage suspect")

        if att_results:
            dangerous = [r for r in att_results
                         if hasattr(r, 'is_dangerous') and r.is_dangerous]
            for att in dangerous:
                indicators.append(
                    f"Pièce jointe dangereuse : {att.filename}"
                )

        # Générer le texte du verdict
        if threat_level == "PHISHING":
            summary = (
                f"⚠️ PHISHING CONFIRMÉ — Score de risque : {score}/100. "
                f"Cet email est une tentative d'arnaque. "
                f"Ne cliquez sur aucun lien et ne répondez pas."
            )
            action = (
                "Supprimez cet email immédiatement. "
                "Signalez-le à votre opérateur et à l'ANTIC Cameroun. "
                "Ne communiquez jamais vos codes secrets ou mots de passe."
            )

        elif threat_level == "SUSPECT":
            summary = (
                f"⚠️ EMAIL SUSPECT — Score de risque : {score}/100. "
                f"Cet email présente des éléments suspects. "
                f"Soyez très prudent avant d'agir."
            )
            action = (
                "Ne cliquez pas sur les liens. "
                "Vérifiez l'identité de l'expéditeur par un autre canal "
                "(appel téléphonique officiel). "
                "En cas de doute, ignorez cet email."
            )

        else:
            # Même pour SAFE, signaler si des indicateurs suspects existent
            if indicators:
                summary = (
                    f"⚠️ EMAIL PROBABLEMENT SÛR MAIS SURVEILLÉ — Score de risque : {score}/100. "
                    f"Des indicateurs suspects ont été relevés mais le score total reste sous le seuil critique. "
                    f"Soyez prudent."
                )
                action = (
                    "Vérifiez l'identité de l'expéditeur avant de cliquer sur un lien ou de répondre. "
                    "Ne communiquez pas d'informations personnelles."
                )
            else:
                summary = (
                    f"✅ EMAIL SÛR — Score de risque : {score}/100. "
                    f"Aucune menace détectée dans cet email."
                )
                action = "Vous pouvez interagir normalement avec cet email."

        return {
            "summary": summary,
            "action": action,
            "indicators": indicators
        }

    # ── Stockage menaces ───────────────────────────────────

    async def _store_threats(
        self,
        analysis_id: str,
        parsed: ParsedEmail,
        score: int,
        url_results: List,
        att_results: List,
        db_session
    ) -> bool:
        """
        Stocke les menaces confirmées dans community_alerts.
        Ne modifie pas la structure existante de la table.
        """
        try:
            stored_count = 0

            # Stocker les URLs malveillantes
            for url_result in (url_results or []):
                if isinstance(url_result, dict) and \
                        url_result.get('is_malicious'):
                    await self._insert_community_alert(
                        db=db_session,
                        threat_type='url',
                        content=url_result['url'],
                        score=score,
                        source=f'email_analysis_{analysis_id}'
                    )
                    stored_count += 1

            # Stocker l'expéditeur si score >= 70
            if score >= 70 and parsed.sender_email:
                await self._insert_community_alert(
                    db=db_session,
                    threat_type='email',
                    content=parsed.sender_email,
                    score=score,
                    source=f'email_analysis_{analysis_id}'
                )
                stored_count += 1

            logger.info(
                f"[Orchestrator] {stored_count} menaces stockées "
                f"depuis analyse {analysis_id}"
            )
            return stored_count > 0

        except Exception as e:
            logger.error(f"[Orchestrator] Stockage menaces error: {e}")
            return False

    async def _insert_community_alert(
        self,
        db,
        threat_type: str,
        content: str,
        score: int,
        source: str
    ) -> None:
        """
        INSERT dans community_alerts existant.
        Adapter les noms de colonnes selon ton modèle réel.
        """
        try:
            from sqlalchemy import text

            # Vérifier si déjà présent (déduplication)
            check = await db.execute(
                text(
                    "SELECT id FROM community_alerts "
                    "WHERE content = :content LIMIT 1"
                ),
                {"content": content}
            )
            if check.fetchone():
                return  # déjà en base, skip

            await db.execute(
                text(
                    "INSERT INTO community_alerts "
                    "(type, content, score, source, created_at) "
                    "VALUES (:type, :content, :score, :source, NOW())"
                ),
                {
                    "type": threat_type,
                    "content": content,
                    "score": score,
                    "source": source
                }
            )
            await db.commit()

        except Exception as e:
            logger.warning(f"[Orchestrator] Insert alert error: {e}")
            # Rollback silencieux — ne pas planter l'analyse pour ça
            try:
                await db.rollback()
            except Exception:
                pass

    # ── Sérialisations ─────────────────────────────────────

    def _serialize_auth(self, auth_result) -> Dict:
        if not auth_result:
            return {
                "spf_valid": False, "dkim_valid": False,
                "dmarc_valid": False, "spoofing_detected": False,
                "score_contribution": 0,
                "spf_detail": "Non analysé",
                "dkim_detail": "Non analysé",
                "dmarc_detail": "Non analysé"
            }
        return {
            "spf_valid": auth_result.spf_valid,
            "dkim_valid": auth_result.dkim_valid,
            "dmarc_valid": auth_result.dmarc_valid,
            "spoofing_detected": auth_result.spoofing_detected,
            "sender_domain": auth_result.sender_domain,
            "declared_sender": auth_result.declared_sender,
            "spf_detail": auth_result.spf_detail,
            "dkim_detail": auth_result.dkim_detail,
            "dmarc_detail": auth_result.dmarc_detail,
            "score_contribution": auth_result.score_contribution
        }

    def _serialize_nlp(self, nlp_result) -> Dict:
        if not nlp_result:
            return {
                "spam_probability": 0.0,
                "phishing_probability": 0.0,
                "score_contribution": 0
            }
        return {
            "spam_probability": round(nlp_result.spam_probability, 3),
            "phishing_probability": round(nlp_result.phishing_probability, 3),
            "urgency_detected": nlp_result.urgency_detected,
            "threat_detected": nlp_result.threat_detected,
            "reward_promise_detected": nlp_result.reward_promise_detected,
            "impersonation_detected": nlp_result.impersonation_detected,
            "impersonated_brand": nlp_result.impersonated_brand,
            "suspicious_keywords": nlp_result.suspicious_keywords,
            "language_detected": nlp_result.language_detected,
            "score_contribution": nlp_result.score_contribution
        }

    def _serialize_attachments(self, att_results) -> List[Dict]:
        if not att_results:
            return []
        result = []
        for att in att_results:
            if not hasattr(att, 'filename'):
                continue
            result.append({
                "filename": att.filename,
                "declared_type": att.declared_type,
                "real_type": att.real_type,
                "type_mismatch": att.type_mismatch,
                "has_malicious_macros": att.has_malicious_macros,
                "virustotal_hash_score": att.virustotal_hash_score,
                "clamav_clean": att.clamav_clean,
                "has_qr_code": att.has_qr_code,
                "qr_code_url": att.qr_code_url,
                "is_dangerous": att.is_dangerous,
                "reasons": att.reasons,
                "score_contribution": att.score_contribution
            })
        return result

    def _error_response(
        self,
        analysis_id: str,
        error: str
    ) -> Dict:
        return {
            "analysis_id": analysis_id,
            "analyzed_at": datetime.utcnow().isoformat(),
            "error": error,
            "global_score": 0,
            "threat_level": "UNKNOWN",
            "can_be_trusted": False,
            "verdict_summary": "Analyse impossible — email malformé",
            "recommended_action": "Vérifiez manuellement cet email",
            "threat_indicators": [],
            "stored_in_community_alerts": False
        }