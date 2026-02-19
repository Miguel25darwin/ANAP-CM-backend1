# Guide de Configuration PostgreSQL pour ANAP-CM

## Option 1: Via Terminal (Rapide)

### Étape 1: Vérifier que PostgreSQL est démarré
```bash
sudo systemctl status postgresql
```

Si ce n'est pas démarré:
```bash
sudo systemctl start postgresql
```

### Étape 2: Exécuter le script de setup
```bash
cd ~/Documents/ANAP-CM-main/backend
sudo -u postgres psql -f setup_database.sql
```

### Étape 3: Vérifier la connexion
```bash
venv/bin/python verify_db_connection.py
```

Si ça affiche "SUCCESS", tu peux démarrer le backend:
```bash
venv/bin/uvicorn main:app --reload
```

---

## Option 2: Via DBeaver (Interface graphique)

### Étape 1: Créer une connexion au serveur PostgreSQL
1. Ouvre DBeaver
2. Clique sur "Database" → "New Database Connection"
3. Sélectionne PostgreSQL
4. Configure:
   - Host: localhost
   - Port: 5432
   - Database: postgres
   - Username: postgres
   - Password: (ton mot de passe PostgreSQL si tu en as défini un)

### Étape 2: Exécuter le script SQL
1. Ouvre le fichier `setup_database.sql` dans DBeaver
2. Exécute tout le script (Ctrl+Enter ou icône ▶️)

### Étape 3: Vérifier dans le terminal
```bash
cd ~/Documents/ANAP-CM-main/backend
venv/bin/python verify_db_connection.py
```

---

## Option 3: Utiliser SQLite (Pour tester rapidement)

Si tu veux juste tester le backend sans configurer PostgreSQL:

```bash
cd ~/Documents/ANAP-CM-main/backend
DATABASE_URL=sqlite:///./sql_app.db venv/bin/uvicorn main:app --reload
```

**Note**: Avec SQLite, tu n'as pas besoin de créer d'utilisateur ou de base de données.
