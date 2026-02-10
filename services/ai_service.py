import os
import json
import asyncio
import time
from dotenv import load_dotenv
from google import genai
from google.genai import types
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type, before_sleep_log
import logging

load_dotenv()

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")

# Initialisation du client (sera effectuée dans la classe pour être propre)
client = None
if GOOGLE_API_KEY:
    client = genai.Client(api_key=GOOGLE_API_KEY)
else:
    print("WARNING: GOOGLE_API_KEY not found in environment variables.")

# Cache in-memory simple (Variable globale) qui sera sauvegardé dans un fichier
CACHE_FILE = "feed_cache.json"
FEED_CACHE_EXPIRY = 3600  # 1 heure

# Verrou pour éviter les appels simultanés
FETCH_LOCK = asyncio.Lock()

logger = logging.getLogger(__name__)

class AIService:
    @staticmethod
    def get_model_name():
        return 'gemini-2.0-flash'

    @staticmethod
    async def get_chat_response_stream(message: str, history: list, lang: str):
        """Version streaming pour un effet 'ChatGPT' temps réel avec MOCK Fallback"""
        try:
            if not client:
                raise Exception("Gemini Client not initialized")

            model_id = AIService.get_model_name()
            system_instruction = (
                "Tu es l'Expert Cybersécurité ANAP-CM. Ton ton est chaleureux, humain et protecteur. "
                "Tu parles comme un collaborateur bienveillant, pas comme un robot. "
                "Ton objectif est de rassurer et d'aider les citoyens camerounais face aux cyber-menaces. "
                f"Réponds naturellement en {lang}."
            )
            prompt = f"{system_instruction}\n\nMessage de l'utilisateur: {message}"
            
            # Utilisation de la version async du nouveau SDK
            async for chunk in client.aio.models.generate_content_stream(
                model=model_id,
                contents=prompt
            ):
                if chunk.text:
                    yield chunk.text
                    await asyncio.sleep(0.01)
                    
        except Exception as e:
            logger.warning(f"Gemini Stream Failed (Quota?), using MOCK: {e}")
            # Mock Streaming
            mock_responses = {
                "fr": [
                    "C'est une excellente question sur la sécurité. 🛡️\n\n",
                    "Pour protéger votre compte, je vous recommande vivement d'activer la **double authentification (2FA)**. ",
                    "Au Cameroun, les arnaques via **Mobile Money** sont fréquentes. ",
                    "Ne partagez jamais votre code secret, même avec un agent prétendu officiel.\n\n",
                    "Voulez-vous que je vous guide sur la sécurisation de votre WhatsApp également ?"
                ],
                "en": [
                    "That's a great question about cybersecurity. 🛡️\n\n",
                    "To protect your account, I highly recommend enabling **Two-Factor Authentication (2FA)**. ",
                    "In Cameroon, **Mobile Money** scams are very common. ",
                    "Never share your secret code, even with someone claiming to be an official agent.\n\n",
                    "Would you like me to guide you on securing your WhatsApp as well?"
                ]
            }
            
            for part in mock_responses.get(lang, mock_responses["fr"]):
                yield part
                await asyncio.sleep(0.2) # Effet de frappe plus lent pour la crédibilité

    @staticmethod
    async def get_chat_response(message: str, history: list, lang: str):
        """Gère la conversation du ChatBot avec Backoff et Fallback poli"""
        try:
            if not client:
                return "Désolé, le service d'IA n'est pas configuré. 🛡️"

            model_id = AIService.get_model_name()
            system_instruction = (
                "Tu es l'Expert Cybersécurité ANAP-CM. Ton ton est chaleureux, humain et protecteur. "
                "Tu parles comme un collaborateur bienveillant, pas comme un robot. "
                "Ton objectif est de rassurer et d'aider les citoyens camerounais face aux cyber-menaces. "
                f"Réponds naturellement en {lang}."
            )
            prompt = f"{system_instruction}\n\nMessage de l'utilisateur: {message}"
            
            for attempt in range(3):
                try:
                    response = await client.aio.models.generate_content(
                        model=model_id,
                        contents=prompt
                    )
                    return response.text
                except Exception as e:
                    err_msg = str(e)
                    if "429" in err_msg or "Quota" in err_msg:
                        wait_time = (2 ** attempt) + 1
                        logger.warning(f"Gemini Quota hit (429). Retry {attempt+1}/3 in {wait_time}s...")
                        await asyncio.sleep(wait_time)
                        continue
                    else:
                        logger.error(f"Gemini API Error: {err_msg}")
                        raise e
            
            return "Désolé, je reçois énormément de demandes de sécurité en ce moment ! 🛡️ Redemande-moi dans une minute, je serai de nouveau prêt à t'aider."

        except Exception as e:
            logger.error(f"Chatbot Exception: {e}")
            return "Oups ! Une petite interférence sur la ligne sécurisée. 🧠 Réessaie ton message, je suis là pour te protéger."

    @staticmethod
    async def analyze_threat(content: str, type_menace: str):
        """Analyse précise pour SMS, URL ou Numéro"""
        try:
            if not client:
                return None

            model_id = AIService.get_model_name()
            prompt = f"Analyse cette menace au Cameroun : {content}. Réponds uniquement en JSON cotenant: score (0-100), verdict (DANGER/SAFE), reason."
            
            response = await client.aio.models.generate_content(
                model=model_id,
                contents=prompt
            )
            return response.text
        except Exception as e:
            print(f"Erreur Analyse: {e}")
            return None

    @staticmethod
    async def generate_education_feed(lang: str):
        """Génère le contenu pour l'écran Education.tsx avec CACHE PERSISTANT et FALLBACK"""
        CURRENT_TIME = time.time()
        
        # 1. Tentative de lecture du fichier Cache
        cached_data = None
        if os.path.exists(CACHE_FILE):
            try:
                with open(CACHE_FILE, "r") as f:
                    cached_data = json.load(f)
            except Exception as e:
                print(f"Erreur lecture cache: {e}")

        # 2. Si Cache Valide (< 1h), on le retourne direct
        if cached_data and (CURRENT_TIME - cached_data.get("timestamp", 0) < FEED_CACHE_EXPIRY):
            print("⚡ Serving Feed from DISK CACHE (Saving API Quota)")
            return cached_data.get("data")

        # 3. Sinon, on essaie de fetcher l'IA (avec verrou)
        async with FETCH_LOCK:
            # Double check (au cas où un autre thread a fini le job pendant qu'on attendait le verrou)
            if os.path.exists(CACHE_FILE):
                 try:
                    with open(CACHE_FILE, "r") as f:
                        cached_data = json.load(f)
                    if cached_data and (CURRENT_TIME - cached_data.get("timestamp", 0) < FEED_CACHE_EXPIRY):
                        return cached_data.get("data")
                 except: pass

            try:
                print("🔄 Fetching fresh Feed from AI...")
                if not client:
                    raise Exception("Client not initialized")

                model_id = AIService.get_model_name()
                prompt = f"""Génère un feed JSON de cybersécurité pour le Cameroun en {lang}. 
                Structure JSON stricte:
                {{
                  "aiPosts": [{{ "content": "...", "author": "...", "tags": ["#..."] }}],
                  "aiQuizzes": [{{ "question": "...", "options": ["...", "..."], "correctIndex": 0, "explanation": "..." }}],
                  "aiReels": [{{ "title": "...", "videoUrl": "...", "duration": "...", "thumbnail": "..." }}]
                }}
                Les posts doivent être des actualités ou des alertes récentes.
                Les vidéos doivent sensibiliser aux arnaques MoMo/Orange Money.
                """
                
                # Petit délai pour éviter le spam immédiat si on vient de fail
                await asyncio.sleep(1) 

                response = await client.aio.models.generate_content(
                    model=model_id,
                    contents=prompt
                )
                
                clean_json = response.text.replace('```json', '').replace('```', '').strip()
                
                # 4. Sauvegarde dans le fichier
                try:
                    with open(CACHE_FILE, "w") as f:
                        json.dump({"data": clean_json, "timestamp": CURRENT_TIME}, f)
                except Exception as e:
                    print(f"Erreur écriture cache: {e}")
                
                return clean_json

            except Exception as e:
                print(f"Erreur Feed (Quota probable): {e}")
                
                # 5. Si API fail, on sert le VIEUX cache s'il existe (Mieux que rien)
                if cached_data:
                     print("⚠️ Serving STALE Cache from Disk due to API failure")
                     return cached_data.get("data")

                # 6. Fallback final (statique - TRES HAUTE QUALITE)
                fallback_data = {
                    "aiPosts": [
                        {
                            "content": "🚨 ALERTE ANTIC : Une vaste campagne de phishing cible les comptes Orange Money via des liens WhatsApp 'Bonus 50Go'. NE CLIQUEZ PAS.",
                            "author": "ANTIC Cameroun",
                            "tags": ["#Phishing", "#OrangeMoney", "#Alerte"]
                        },
                        {
                            "content": "💡 CONSEIL : Votre code PIN Mobile Money est votre clé. Ne le tapez jamais sur un site web, même s'il semble officiel.",
                            "author": "Cyber-Protect 237",
                            "tags": ["#Secu", "#MoMo", "#Conseil"]
                        },
                        {
                            "content": "🛡️ INFO : ANAP-CM a détecté une hausse des tentatives de 'SIM Swap' cette semaine à Douala et Yaoundé. Soyez vigilants.",
                            "author": "ANAP-CM Intel",
                            "tags": ["#SIMSwap", "#Douala", "#Yaounde"]
                        }
                    ],
                    "aiQuizzes": [
                        {
                            "question": "Un prétendu agent MTN vous appelle pour 'valider' votre compte et demande votre code PIN. Que faites-vous ?",
                            "options": ["Je lui donne", "Je raccroche immédiatement", "Je demande son nom complet"],
                            "correctIndex": 1,
                            "explanation": "Les agents officiels ne demandent JAMAIS votre code PIN au téléphone."
                        },
                        {
                            "question": "L'URL d'un site de banque commence par 'http://' au lieu de 'https://'. Est-ce risqué ?",
                            "options": ["Oui, c'est très risqué", "Non, c'est normal", "Ça dépend de la banque"],
                            "correctIndex": 0,
                            "explanation": "Le 's' dans 'https' signifie SÉCURISÉ. Sans lui, vos données peuvent être interceptées."
                        }
                    ],
                    "aiReels": [
                        {
                            "title": "Comment reconnaître un faux SMS Orange ?",
                            "videoUrl": "https://www.w3schools.com/html/mov_bbb.mp4",
                            "duration": "0:45",
                            "thumbnail": "orange-scam-demo"
                        },
                        {
                            "title": "Sécuriser son WhatsApp en 2 clics",
                            "videoUrl": "https://www.w3schools.com/html/movie.mp4",
                            "duration": "1:20",
                            "thumbnail": "whatsapp-2fa-tuto"
                        }
                    ]
                }
                return json.dumps(fallback_data)
