# ============================================================
# ANAP-CM — services/email/auth_verifier.py — @MIGuel25
# Vérification SPF / DKIM / DMARC — Anti-Spoofing
# NOUVEAU FICHIER — indépendant de l'existant
# ============================================================

import re
import logging
import asyncio
from typing import Optional, Dict, Any
import dns.resolver
import dns.exception

logger = logging.getLogger("anap_cm.auth_verifier")


class AuthVerificationResult:
    def __init__(self):
        self.spf_valid: bool = False
        self.dkim_valid: bool = False
        self.dmarc_valid: bool = False
        self.spoofing_detected: bool = False
        self.sender_domain: str = ""
        self.declared_sender: str = ""
        self.real_sender_ip: Optional[str] = None
        self.spf_detail: str = "Non vérifié"
        self.dkim_detail: str = "Non vérifié"
        self.dmarc_detail: str = "Non vérifié"
        self.score_contribution: int = 0


class EmailAuthVerifier:
    """
    Vérifie l'authenticité de l'expéditeur via SPF, DKIM et DMARC.
    C'est le moteur anti-spoofing — il détecte quand quelqu'un
    prétend être Orange Money, MTN, ou une banque mais n'est pas
    l'expéditeur légitime.
    """

    # Domaines légitimes camerounais à surveiller particulièrement
    HIGH_VALUE_DOMAINS = {
        'orangemoney.cm', 'orange.cm', 'mtn.cm', 'mtnmobilemoney.cm',
        'camtel.cm', 'nexttel.cm', 'ecobank.cm', 'afriland.com',
        'sgbc.cm', 'bicec.com', 'antic.cm', 'minfi.cm',
        'campost.cm', 'expressunion.com', 'emi.cm'
    }

    async def verify(
        self,
        sender_email: str,
        headers: Dict[str, str],
        received_spf: Optional[str] = None,
        auth_results: Optional[str] = None,
        dkim_signature: Optional[str] = None
    ) -> AuthVerificationResult:
        """
        Point d'entrée principal — analyse complète en parallèle.
        """
        result = AuthVerificationResult()

        if not sender_email:
            result.spoofing_detected = True
            result.score_contribution = 35
            return result

        result.declared_sender = sender_email
        result.sender_domain = sender_email.split('@')[-1].lower() \
            if '@' in sender_email else sender_email

        # Lancer les 3 vérifications en parallèle
        spf_task = asyncio.create_task(
            self._verify_spf(result, received_spf, headers)
        )
        dkim_task = asyncio.create_task(
            self._verify_dkim(result, auth_results, dkim_signature)
        )
        dmarc_task = asyncio.create_task(
            self._verify_dmarc(result)
        )

        await asyncio.gather(spf_task, dkim_task, dmarc_task)

        # Calcul du score et détection spoofing
        self._compute_score(result)

        return result

    # ── Vérification SPF ───────────────────────────────────

    async def _verify_spf(
        self,
        result: AuthVerificationResult,
        received_spf: Optional[str],
        headers: Dict[str, str]
    ) -> None:
        """
        SPF vérifie que le serveur expéditeur est autorisé
        à envoyer pour ce domaine.
        """
        try:
            # Méthode 1 : lire le header Received-SPF si présent
            if received_spf:
                spf_lower = received_spf.lower()
                if 'pass' in spf_lower:
                    result.spf_valid = True
                    result.spf_detail = "SPF : PASS — serveur autorisé"
                    return
                elif 'fail' in spf_lower:
                    result.spf_valid = False
                    result.spf_detail = "SPF : FAIL — serveur NON autorisé"
                    return
                elif 'softfail' in spf_lower:
                    result.spf_valid = False
                    result.spf_detail = "SPF : SOFTFAIL — suspect"
                    return
                elif 'neutral' in spf_lower:
                    result.spf_valid = True
                    result.spf_detail = "SPF : NEUTRAL"
                    return

            # Méthode 2 : lire Authentication-Results
            auth_res = headers.get('authentication-results', '')
            if auth_res:
                if 'spf=pass' in auth_res.lower():
                    result.spf_valid = True
                    result.spf_detail = "SPF : PASS (via Authentication-Results)"
                    return
                elif 'spf=fail' in auth_res.lower():
                    result.spf_valid = False
                    result.spf_detail = "SPF : FAIL (via Authentication-Results)"
                    return

            # Méthode 3 : requête DNS SPF directe
            await self._dns_spf_lookup(result)

        except Exception as e:
            logger.warning(f"[AuthVerifier] SPF check error: {e}")
            result.spf_detail = f"SPF : Non vérifié ({str(e)[:50]})"

    async def _dns_spf_lookup(
        self,
        result: AuthVerificationResult
    ) -> None:
        """Vérifie l'enregistrement SPF DNS du domaine expéditeur"""
        try:
            loop = asyncio.get_event_loop()
            answers = await loop.run_in_executor(
                None,
                lambda: dns.resolver.resolve(
                    result.sender_domain, 'TXT'
                )
            )

            for rdata in answers:
                txt = str(rdata).strip('"')
                if txt.startswith('v=spf1'):
                    if '-all' in txt:
                        # Politique stricte définie
                        result.spf_detail = (
                            f"SPF DNS: enregistrement trouvé — "
                            f"politique stricte"
                        )
                    elif '~all' in txt:
                        result.spf_detail = (
                            f"SPF DNS: enregistrement trouvé — "
                            f"politique souple"
                        )
                    # On ne peut pas confirmer PASS sans IP expéditeur
                    result.spf_valid = True
                    return

            result.spf_valid = False
            result.spf_detail = "SPF DNS: aucun enregistrement SPF"

        except dns.resolver.NXDOMAIN:
            result.spf_valid = False
            result.spf_detail = "SPF DNS: domaine introuvable"
        except dns.exception.DNSException:
            result.spf_valid = False
            result.spf_detail = "SPF DNS: erreur de résolution"
        except Exception as e:
            result.spf_detail = f"SPF DNS: erreur ({str(e)[:50]})"

    # ── Vérification DKIM ──────────────────────────────────

    async def _verify_dkim(
        self,
        result: AuthVerificationResult,
        auth_results: Optional[str],
        dkim_signature: Optional[str]
    ) -> None:
        """
        DKIM vérifie la signature cryptographique de l'email.
        Une signature DKIM valide prouve que l'email n'a pas
        été modifié en transit.
        """
        try:
            # Méthode 1 : lire Authentication-Results
            if auth_results:
                auth_lower = auth_results.lower()
                if 'dkim=pass' in auth_lower:
                    result.dkim_valid = True
                    result.dkim_detail = "DKIM : PASS — signature valide"
                    return
                elif 'dkim=fail' in auth_lower:
                    result.dkim_valid = False
                    result.dkim_detail = "DKIM : FAIL — signature invalide"
                    return
                elif 'dkim=none' in auth_lower:
                    result.dkim_valid = False
                    result.dkim_detail = "DKIM : NONE — pas de signature"
                    return

            # Méthode 2 : présence de signature DKIM
            if dkim_signature:
                # Extraire le domaine signataire
                d_match = re.search(r'd=([^;]+)', dkim_signature)
                if d_match:
                    signing_domain = d_match.group(1).strip()
                    if signing_domain.lower() == result.sender_domain.lower():
                        result.dkim_valid = True
                        result.dkim_detail = (
                            f"DKIM : signature présente "
                            f"(domaine: {signing_domain})"
                        )
                    else:
                        result.dkim_valid = False
                        result.dkim_detail = (
                            f"DKIM : domaine signataire différent "
                            f"({signing_domain} ≠ {result.sender_domain})"
                        )
                else:
                    result.dkim_valid = True
                    result.dkim_detail = "DKIM : signature présente"
            else:
                result.dkim_valid = False
                result.dkim_detail = "DKIM : aucune signature détectée"

        except Exception as e:
            logger.warning(f"[AuthVerifier] DKIM check error: {e}")
            result.dkim_detail = f"DKIM : Non vérifié ({str(e)[:50]})"

    # ── Vérification DMARC ─────────────────────────────────

    async def _verify_dmarc(
        self,
        result: AuthVerificationResult
    ) -> None:
        """
        DMARC définit la politique de l'organisation pour traiter
        les emails qui échouent SPF/DKIM.
        """
        try:
            loop = asyncio.get_event_loop()
            dmarc_domain = f"_dmarc.{result.sender_domain}"

            answers = await loop.run_in_executor(
                None,
                lambda: dns.resolver.resolve(dmarc_domain, 'TXT')
            )

            for rdata in answers:
                txt = str(rdata).strip('"')
                if txt.startswith('v=DMARC1'):
                    result.dmarc_valid = True

                    # Politique définie
                    p_match = re.search(r'p=(\w+)', txt)
                    policy_val = p_match.group(1) if p_match else 'none'

                    policy_desc = {
                        'none':     'surveillance uniquement',
                        'quarantine': 'mise en quarantaine',
                        'reject':   'rejet strict'
                    }.get(policy_val, policy_val)

                    result.dmarc_detail = (
                        f"DMARC : politique '{policy_val}' "
                        f"({policy_desc})"
                    )
                    return

            result.dmarc_valid = False
            result.dmarc_detail = "DMARC : aucune politique définie"

        except dns.resolver.NXDOMAIN:
            result.dmarc_valid = False
            result.dmarc_detail = "DMARC : domaine sans politique DMARC"
        except dns.exception.DNSException:
            result.dmarc_valid = False
            result.dmarc_detail = "DMARC : erreur de résolution DNS"
        except Exception as e:
            result.dmarc_detail = f"DMARC : Non vérifié ({str(e)[:50]})"

    # ── Calcul du score ────────────────────────────────────

    def _compute_score(self, result: AuthVerificationResult) -> None:
        """
        Calcule la contribution au score de risque global.
        Un email légitime doit passer SPF + DKIM + DMARC.
        """
        score = 0
        is_high_value = result.sender_domain in self.HIGH_VALUE_DOMAINS

        # SPF échoue
        if not result.spf_valid:
            score += 25 if is_high_value else 15
            result.spoofing_detected = True

        # DKIM échoue
        if not result.dkim_valid:
            score += 20 if is_high_value else 12

        # DMARC absent
        if not result.dmarc_valid:
            score += 10

        # Domaine haute valeur sans aucune auth
        if is_high_value and not any([
            result.spf_valid,
            result.dkim_valid
        ]):
            score += 30  # bonus spoofing confirmé
            result.spoofing_detected = True

        result.score_contribution = min(score, 50)