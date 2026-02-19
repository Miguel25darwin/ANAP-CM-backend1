# 🚀 ANAP-CM Backend - Guide de Configuration

## ✅ État Actuel

Le backend **démarre maintenant correctement** même sans base de données PostgreSQL configurée !

Tu verras ce message au démarrage :
```
⚠️  ATTENTION: Impossible de se connecter à la base de données
   Le backend va démarrer mais les endpoints nécessitant la DB ne fonctionneront pas.
```

---

## 🔧 Option 1: Configuration PostgreSQL (Recommandé pour production)

### Méthode Rapide (Une seule commande)

```bash
cd ~/Documents/ANAP-CM-main/backend
sudo python3 setup_postgres_auto.py
```

Entre ton mot de passe sudo, et le script va créer automatiquement:
- L'utilisateur `miguel` avec mot de passe `MIGuel25`
- La base de données `anap_db`
- Tous les privilèges nécessaires

### Méthode Manuelle (via DBeaver)

1. Ouvre DBeaver
2. Connecte-toi à PostgreSQL (utilisateur `postgres`)
3. Exécute ce SQL:

```sql
CREATE USER miguel WITH PASSWORD 'MIGuel25';
CREATE DATABASE anap_db OWNER miguel;
GRANT ALL PRIVILEGES ON DATABASE anap_db TO miguel;
```

### Vérification

Après configuration, teste la connexion:
```bash
venv/bin/python verify_db_connection.py
```

Si tu vois "SUCCESS", redémarre le backend:
```bash
venv/bin/uvicorn main:app --reload
```

---

## 🗃️ Option 2: Utiliser SQLite (Rapide pour tester)

Pas besoin de PostgreSQL, lance directement:

```bash
DATABASE_URL=sqlite:///./sql_app.db venv/bin/uvicorn main:app --reload
```

✅ **Avantage**: Aucune configuration requise, fichier de BD local
⚠️ **Inconvénient**: Moins performant en production

---

## 📋 Commandes Utiles

### Démarrer PostgreSQL
```bash
sudo systemctl start postgresql
sudo systemctl status postgresql
```

### Voir les utilisateurs PostgreSQL
```bash
sudo -u postgres psql -c "\du"
```

### Voir les bases de données
```bash
sudo -u postgres psql -c "\l"
```

---

## 🐛 Problèmes Fréquents

### "Address already in use"
Un autre processus utilise le port 8000. Tue-le:
```bash
pkill -f "uvicorn main:app"
```

### "authentification par mot de passe échouée"
L'utilisateur `miguel` n'existe pas encore. Lance:
```bash
sudo python3 setup_postgres_auto.py
```

---

## ✨ Fichiers Créés

- `setup_postgres_auto.py` - Script automatique de configuration PostgreSQL
- `setup_database.sql` - Script SQL manuel pour DBeaver
- `verify_db_connection.py` - Test de connexion à la base de données
- `requirements.txt` - Toutes les dépendances nécessaires (déjà installées)

Tu es prêt ! 🎉
