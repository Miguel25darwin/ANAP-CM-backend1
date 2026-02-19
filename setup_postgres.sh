#!/bin/bash
# Script de configuration PostgreSQL pour ANAP-CM
# Crée l'utilisateur 'miguel' et la base de données 'anap_db'

echo "🔧 Configuration PostgreSQL pour ANAP-CM"
echo ""

# Vérifier si PostgreSQL est actif
if ! systemctl is-active --quiet postgresql; then
    echo "⚠️  PostgreSQL n'est pas démarré. Démarrage..."
    sudo systemctl start postgresql
    sleep 2
fi

echo "1️⃣  Création de l'utilisateur 'miguel'..."
sudo -u postgres psql -c "CREATE USER miguel WITH PASSWORD 'MIGuel25';" 2>/dev/null
if [ $? -eq 0 ]; then
    echo "   ✅ Utilisateur créé"
else
    echo "   ℹ️  L'utilisateur existe déjà"
fi

echo ""
echo "2️⃣  Création de la base de données 'anap_db'..."
sudo -u postgres psql -c "CREATE DATABASE anap_db OWNER miguel;" 2>/dev/null
if [ $? -eq 0 ]; then
    echo "   ✅ Base de données créée"
else
    echo "   ℹ️  La base de données existe déjà"
fi

echo ""
echo "3️⃣  Attribution des privilèges..."
sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE anap_db TO miguel;"
sudo -u postgres psql -d anap_db -c "GRANT ALL ON SCHEMA public TO miguel;"
sudo -u postgres psql -d anap_db -c "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO miguel;"
sudo -u postgres psql -d anap_db -c "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO miguel;"
echo "   ✅ Privilèges accordés"

echo ""
echo "4️⃣  Test de connexion..."
if python3 verify_db_connection.py 2>/dev/null | grep -q "SUCCESS"; then
    echo "   ✅ Connexion réussie !"
    echo ""
    echo "🎉 Configuration terminée avec succès !"
    echo ""
    echo "Tu peux maintenant redémarrer ton backend:"
    echo "   Ctrl+C (pour arrêter le serveur actuel)"
    echo "   venv/bin/uvicorn main:app --reload"
else
    echo "   ⚠️  Test de connexion échoué"
    echo "   Vérifie les credentials dans .env"
fi
