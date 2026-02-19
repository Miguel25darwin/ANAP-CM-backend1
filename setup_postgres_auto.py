#!/usr/bin/env python3
"""
Script d'initialisation automatique de la base de données PostgreSQL
Crée l'utilisateur et la base de données si nécessaire
"""
import subprocess
import sys

def run_psql_command(command, as_postgres=True):
    """Exécute une commande psql"""
    try:
        if as_postgres:
            result = subprocess.run(
                ['sudo', '-u', 'postgres', 'psql', '-c', command],
                capture_output=True,
                text=True,
                timeout=10
            )
        else:
            result = subprocess.run(
                ['psql', '-c', command],
                capture_output=True,
                text=True,
                timeout=10
            )
        return result.returncode == 0, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return False, "", "Timeout"
    except Exception as e:
        return False, "", str(e)

def main():
    print("🔧 Initialisation de PostgreSQL pour ANAP-CM...")
    print()
    
    # Vérifier si l'utilisateur miguel existe
    print("1️⃣  Vérification de l'utilisateur 'miguel'...")
    success, stdout, stderr = run_psql_command(
        "SELECT 1 FROM pg_roles WHERE rolname='miguel';"
    )
    
    user_exists = success and "1 row" in stdout
    
    if not user_exists:
        print("   → Création de l'utilisateur 'miguel'...")
        success, stdout, stderr = run_psql_command(
            "CREATE USER miguel WITH PASSWORD 'MIGuel25';"
        )
        if success:
            print("   ✅ Utilisateur créé avec succès")
        else:
            if "already exists" in stderr:
                print("   ✅ Utilisateur existe déjà")
            else:
                print(f"   ❌ Erreur: {stderr}")
                print("\n⚠️  Besoin des privilèges sudo. Exécute:")
                print("   sudo python3 setup_postgres_auto.py")
                sys.exit(1)
    else:
        print("   ✅ Utilisateur existe déjà")
    
    # Vérifier si la base de données existe
    print("\n2️⃣  Vérification de la base de données 'anap_db'...")
    success, stdout, stderr = run_psql_command(
        "SELECT 1 FROM pg_database WHERE datname='anap_db';"
    )
    
    db_exists = success and "1 row" in stdout
    
    if not db_exists:
        print("   → Création de la base de données 'anap_db'...")
        success, stdout, stderr = run_psql_command(
            "CREATE DATABASE anap_db OWNER miguel;"
        )
        if success:
            print("   ✅ Base de données créée avec succès")
        else:
            if "already exists" in stderr:
                print("   ✅ Base de données existe déjà")
            else:
                print(f"   ❌ Erreur: {stderr}")
                sys.exit(1)
    else:
        print("   ✅ Base de données existe déjà")
    
    # Donner les privilèges
    print("\n3️⃣  Configuration des privilèges...")
    success, stdout, stderr = run_psql_command(
        "GRANT ALL PRIVILEGES ON DATABASE anap_db TO miguel;"
    )
    if success:
        print("   ✅ Privilèges accordés")
    
    print("\n✅ Configuration PostgreSQL terminée!")
    print("\n🚀 Tu peux maintenant lancer le backend:")
    print("   venv/bin/uvicorn main:app --reload")
    print()

if __name__ == "__main__":
    main()
