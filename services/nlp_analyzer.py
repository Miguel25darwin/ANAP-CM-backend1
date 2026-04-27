# ============================================================
# ANAP-CM — services/email/nlp_analyzer.py — @MIGuel25
# Analyse NLP du contenu textuel des emails
# Détection phishing par intelligence artificielle
# NOUVEAU FICHIER — indépendant de l'existant
# ============================================================

import re
import logging
from typing import List, Optional, Tuple
import asyncio

logger = logging.getLogger("anap_cm.nlp_analyzer")


class NLPAnalysisResult:
    def __init__(self):
        self.spam_probability: float = 0.0
        self.phishing_probability: float = 0.0
        self.urgency_detected: bool = False
        self.threat_detected: bool = False
        self.reward_promise_detected: bool = False
        self.impersonation_detected: bool = False
        self.impersonated_brand: Optional[str] = None
        self.suspicious_keywords: List[str] = []
        self.language_detected: str = "unknown"
        self.score_contribution: int = 0


class EmailNLPAnalyzer:
    """
    Moteur NLP d'analyse du contenu textuel d'un email.

    Stratégie hybride :
    1. Règles linguistiques (rapide, 0 GPU) — première ligne
    2. Modèle ML transformers si disponible — confirmation
    """

    # ── Dictionnaires de patterns ──────────────────────────

    URGENCY_PATTERNS_FR = [
        r'urgent[e]?', r'immédiatement', r'dans les?\s*\d+\s*heure',
        r'expire\s*(dans|le|à)', r'action\s*requise',
        r'votre\s*compte\s*(sera\s*)?(bloqué|suspendu|fermé)',
        r'dernière\s*chance', r'délai\s*imparti',
        r'répondez\s*(immédiatement|aujourd\'hui|maintenant)',
        r'vérifiez\s*maintenant', r'mise\s*à\s*jour\s*obligatoire',
        r'votre\s*accès\s*sera\s*suspendu'
    ]

    URGENCY_PATTERNS_EN = [
        r'urgent', r'immediately', r'within\s*\d+\s*hour',
        r'expires?\s*(in|on|at)', r'action\s*required',
        r'your\s*account\s*(will\s*)?(be\s*)?(suspended|blocked|closed)',
        r'last\s*chance', r'respond\s*(immediately|today|now)',
        r'verify\s*now', r'mandatory\s*update',
        r'your\s*access\s*will\s*be\s*suspended'
    ]

    THREAT_PATTERNS_FR = [
        r'sinon\s*(votre|vous)', r'faute\s*de\s*quoi',
        r'des\s*poursuites\s*judiciaires', r'huissier',
        r'tribunal', r'police', r'arrestation',
        r'compte\s*(débité|prélevé)', r'vous\s*devez\s*payer',
        r'amendes?', r'pénalités?'
    ]

    THREAT_PATTERNS_EN = [
        r'otherwise\s*(your|you)', r'legal\s*action',
        r'lawsuit', r'police', r'arrest',
        r'account\s*(charged|debited)', r'you\s*(must|have\s*to)\s*pay',
        r'fines?', r'penalties?', r'court'
    ]

    REWARD_PATTERNS_FR = [
        r'vous\s*(avez\s*)?(gagné|êtes\s*sélectionné)',
        r'félicitations', r'tirage\s*au\s*sort', r'loterie',
        r'prix\s*spécial', r'cadeau\s*gratuit', r'offre\s*exclusive',
        r'récompense', r'bonus\s*de\s*bienvenue',
        r'réclamez\s*votre', r'claim\s*your',
        r'\d+[\s]*(fcfa|xaf|€|\$)\s*(gratuit|offert|gagné)',
        r'héritage', r'succession', r'million'
    ]

    REWARD_PATTERNS_EN = [
        r'you\s*(have\s*)?(won|are\s*selected)',
        r'congratulations', r'lottery', r'raffle',
        r'special\s*prize', r'free\s*gift', r'exclusive\s*offer',
        r'reward', r'welcome\s*bonus',
        r'claim\s*your', r'unclaimed\s*funds',
        r'inheritance', r'estate', r'million\s*(dollars?|euros?)'
    ]

    # Marques usurpées les plus fréquentes au Cameroun
    IMPERSONATED_BRANDS = {
        # Mobile Money Cameroun
        'orange money': [
            r'orange\s*money', r'orangemoney', r'om\s*cameroun'
        ],
        'mtn momo': [
            r'mtn\s*mobile\s*money', r'mtn\s*momo', r'mtnmomo'
        ],
        # Banques
        'ecobank': [r'ecobank'],
        'afriland': [r'afriland', r'ccei\s*bank'],
        'sgbc': [r'sgbc', r'société\s*générale'],
        'bicec': [r'bicec'],
        # Institutions
        'antic': [r'antic', r'agence\s*nationale\s*tic'],
        'douanes': [r'douane[s]?\s*cameroun'],
        'minfi': [r'minfi', r'ministère\s*des\s*finances'],
        # Télécoms
        'camtel': [r'camtel'],
        'nexttel': [r'nexttel'],
        # Livraison
        'campost': [r'campost', r'la\s*poste\s*cameroun'],
        # International
        'paypal': [r'paypal'],
        'western union': [r'western\s*union'],
        'moneygram': [r'moneygram'],
        'dhl': [r'dhl'],
        'fedex': [r'fedex'],
        'amazon': [r'amazon'],
        'google': [r'google\s*(pay|wallet|account)'],
        'microsoft': [r'microsoft', r'outlook', r'hotmail']
    }

    # Mots-clés demande d'informations sensibles
    SENSITIVE_REQUEST_PATTERNS = [
        r'(votre|your|ton)\s*(mot\s*de\s*passe|password|mdp)',
        r'(votre|your|ton)\s*(code\s*(pin|secret|otp|sms))',
        r'(votre|your|ton)\s*(numéro\s*de\s*carte|card\s*number)',
        r'(entrez?|saisissez?|enter|type)\s*(votre|your|ton)',
        r'(confirmez?|confirm)\s*(votre|your)\s*(identité|identity)',
        r'cvv', r'cvc', r'code\s*de\s*vérification',
        r'numéro\s*de\s*sécurité\s*sociale'
    ]

    def __init__(self):
        self._ml_model = None
        self._ml_tokenizer = None
        self._ml_loaded = False
        self._ml_available = False

    async def analyze(
        self,
        text: str,
        subject: Optional[str] = None,
        sender: Optional[str] = None
    ) -> NLPAnalysisResult:
        """
        Analyse complète du contenu textuel.
        Combine règles linguistiques + ML si disponible.
        """
        result = NLPAnalysisResult()

        if not text and not subject:
            return result

        # Texte complet à analyser
        full_text = f"{subject or ''} {text}".strip()
        full_text_lower = full_text.lower()

        # Détection langue
        result.language_detected = self._detect_language(full_text_lower)

        # Analyses règles (rapide, synchrone)
        result.urgency_detected = self._detect_urgency(full_text_lower)
        result.threat_detected = self._detect_threat(full_text_lower)
        result.reward_promise_detected = self._detect_reward(full_text_lower)
        result.suspicious_keywords = self._extract_suspicious_keywords(
            full_text_lower
        )

        # Détection usurpation de marque
        brand, detected = self._detect_impersonation(
            full_text_lower, sender or ''
        )
        result.impersonation_detected = detected
        result.impersonated_brand = brand

        # Score ML si disponible
        ml_phishing_score = 0.0
        ml_spam_score = 0.0

        if self._ml_available or await self._try_load_ml_model():
            ml_phishing_score, ml_spam_score = \
                await self._ml_analyze(full_text)

        # Calcul probabilités finales
        rule_score = self._compute_rule_score(result)
        result.phishing_probability = min(
            1.0,
            (rule_score / 100) * 0.6 + ml_phishing_score * 0.4
        )
        result.spam_probability = min(
            1.0,
            (rule_score / 100) * 0.5 + ml_spam_score * 0.5
        )

        result.score_contribution = self._compute_score(result)
        return result

    # ── Détections par règles ──────────────────────────────

    def _detect_language(self, text: str) -> str:
        fr_words = len(re.findall(
            r'\b(le|la|les|un|une|des|est|sont|vous|votre|'
            r'voici|merci|bonjour)\b', text
        ))
        en_words = len(re.findall(
            r'\b(the|is|are|you|your|this|that|have|has|'
            r'hello|dear|please)\b', text
        ))
        if fr_words > en_words:
            return 'fr'
        elif en_words > fr_words:
            return 'en'
        return 'mixed'

    def _detect_urgency(self, text: str) -> bool:
        patterns = self.URGENCY_PATTERNS_FR + self.URGENCY_PATTERNS_EN
        for p in patterns:
            if re.search(p, text, re.IGNORECASE):
                return True
        return False

    def _detect_threat(self, text: str) -> bool:
        patterns = self.THREAT_PATTERNS_FR + self.THREAT_PATTERNS_EN
        for p in patterns:
            if re.search(p, text, re.IGNORECASE):
                return True
        return False

    def _detect_reward(self, text: str) -> bool:
        patterns = self.REWARD_PATTERNS_FR + self.REWARD_PATTERNS_EN
        for p in patterns:
            if re.search(p, text, re.IGNORECASE):
                return True
        return False

    def _detect_impersonation(
        self,
        text: str,
        sender_email: str
    ) -> Tuple[Optional[str], bool]:
        """
        Détecte si l'email prétend venir d'une marque connue
        mais que l'adresse expéditeur ne correspond pas.
        """
        for brand, patterns in self.IMPERSONATED_BRANDS.items():
            for pattern in patterns:
                if re.search(pattern, text, re.IGNORECASE):
                    # Vérifier si le domaine expéditeur est légitime
                    brand_domains = self._get_brand_domains(brand)
                    sender_domain = sender_email.split('@')[-1].lower() \
                        if '@' in sender_email else ''

                    is_legitimate = any(
                        bd in sender_domain
                        for bd in brand_domains
                    )

                    if not is_legitimate:
                        return brand, True
        return None, False

    def _get_brand_domains(self, brand: str) -> List[str]:
        """Retourne les domaines légitimes d'une marque"""
        domain_map = {
            'orange money': ['orange.cm', 'orangemoney.cm'],
            'mtn momo': ['mtn.cm', 'mtnmobilemoney.cm', 'momo.mtn.cm'],
            'ecobank': ['ecobank.com', 'ecobank.cm'],
            'afriland': ['afrilandfirstbank.com', 'afriland.com'],
            'sgbc': ['sgbc.cm', 'socgen.cm'],
            'bicec': ['bicec.com'],
            'antic': ['antic.cm'],
            'camtel': ['camtel.cm'],
            'nexttel': ['nexttel.cm'],
            'campost': ['campost.cm'],
            'paypal': ['paypal.com'],
            'western union': ['westernunion.com'],
            'dhl': ['dhl.com'],
            'fedex': ['fedex.com'],
            'amazon': ['amazon.com', 'amazon.fr'],
            'google': ['google.com', 'accounts.google.com'],
            'microsoft': ['microsoft.com', 'live.com', 'outlook.com']
        }
        return domain_map.get(brand, [brand.replace(' ', '') + '.com'])

    def _extract_suspicious_keywords(self, text: str) -> List[str]:
        found = []
        all_patterns = (
            self.URGENCY_PATTERNS_FR + self.URGENCY_PATTERNS_EN +
            self.THREAT_PATTERNS_FR + self.THREAT_PATTERNS_EN +
            self.REWARD_PATTERNS_FR + self.REWARD_PATTERNS_EN +
            self.SENSITIVE_REQUEST_PATTERNS
        )
        for pattern in all_patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                found.append(match.group(0)[:50])
        return list(set(found))[:10]

    def _compute_rule_score(self, result: NLPAnalysisResult) -> int:
        score = 0
        if result.urgency_detected:
            score += 20
        if result.threat_detected:
            score += 25
        if result.reward_promise_detected:
            score += 20
        if result.impersonation_detected:
            score += 35
        score += len(result.suspicious_keywords) * 3
        return min(score, 100)

    # ── Analyse ML ─────────────────────────────────────────

    async def _try_load_ml_model(self) -> bool:
        """
        Tente de charger le modèle HuggingFace.
        Silencieux si non disponible (pas de GPU requis).
        """
        if self._ml_loaded:
            return self._ml_available

        try:
            loop = asyncio.get_event_loop()

            def load_model():
                from transformers import pipeline
                # Modèle léger pré-entraîné détection spam/phishing
                return pipeline(
                    "text-classification",
                    model="mrm8488/bert-tiny-finetuned-sms-spam-detection",
                    device=-1  # CPU uniquement
                )

            self._ml_model = await loop.run_in_executor(None, load_model)
            self._ml_available = True
            logger.info("[NLP] Modèle ML chargé avec succès")

        except Exception as e:
            logger.warning(
                f"[NLP] Modèle ML non disponible (mode règles uniquement): "
                f"{str(e)[:100]}"
            )
            self._ml_available = False

        self._ml_loaded = True
        return self._ml_available

    async def _ml_analyze(
        self,
        text: str
    ) -> Tuple[float, float]:
        """Analyse ML — retourne (phishing_prob, spam_prob)"""
        try:
            if not self._ml_model:
                return 0.0, 0.0

            # Tronquer le texte (limite du modèle)
            text_truncated = text[:512]

            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None,
                lambda: self._ml_model(text_truncated)
            )

            if result and len(result) > 0:
                label = result[0].get('label', '').upper()
                score = result[0].get('score', 0.0)

                if 'SPAM' in label or 'PHISH' in label:
                    return score, score
                else:
                    return 1.0 - score, 1.0 - score

        except Exception as e:
            logger.warning(f"[NLP] ML analyze error: {e}")

        return 0.0, 0.0

    def _compute_score(self, result: NLPAnalysisResult) -> int:
        """Score final NLP (contribution au score global)"""
        score = int(result.phishing_probability * 40)
        if result.impersonation_detected:
            score += 20
        if result.threat_detected:
            score += 10
        return min(score, 40)