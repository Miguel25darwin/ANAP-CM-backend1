import re

def ai_guard_check(content: str) -> bool:
    """
    Vérifie si le contenu généré par l'IA ou l'utilisateur respecte les règles de sécurité.
    Retourne True si OK, lève une exception ou retourne False sinon.
    Pour l'instant, c'est un placeholder.
    """
    # Liste de mots interdits basiques (placeholder)
    forbidden_words = ["arnaque_interdite", "insulte_grave"] 
    for word in forbidden_words:
        if word in content.lower():
            raise ValueError("Contenu inapproprié détecté.")
    return True

def sanitize_ai_output(content: str) -> str:
    """
    Nettoie la sortie de l'IA (enlève les balises markdown json, etc.)
    """
    if not content:
        return ""
    
    # Enlève les blocs de code markdown
    cleaned = content.replace("```json", "").replace("```", "").strip()
    
    # Autres nettoyages si nécessaire
    return cleaned
