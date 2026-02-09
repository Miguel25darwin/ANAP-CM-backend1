import os
from sqlalchemy import create_engine, text
from dotenv import load_dotenv

# Charger les variables depuis le .env (adapte le chemin si nécessaire)
load_dotenv("backend/.env")

DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    # Si DATABASE_URL n'est pas dans le .env, on la construit
    user = os.getenv("POSTGRES_USER", "postgres")
    password = os.getenv("POSTGRES_PASSWORD", "")
    server = os.getenv("POSTGRES_SERVER", "localhost")
    db = os.getenv("POSTGRES_DB", "app")
    DATABASE_URL = f"postgresql://{user}:{password}@{server}/{db}"

engine = create_engine(DATABASE_URL)

def repair():
    columns_to_add = [
        ("full_name", "VARCHAR(255)"),
        ("points", "INTEGER DEFAULT 0"),
        ("is_premium", "BOOLEAN DEFAULT FALSE"),
        ("is_admin", "BOOLEAN DEFAULT FALSE"),
        ("role", "VARCHAR(50) DEFAULT 'user'")
    ]
    
    with engine.connect() as conn:
        print("🛠️  Début de la réparation de la table 'users'...")
        for col_name, col_type in columns_to_add:
            try:
                conn.execute(text(f"ALTER TABLE users ADD COLUMN {col_name} {col_type};"))
                conn.commit()
                print(f"✅ Colonne '{col_name}' ajoutée.")
            except Exception as e:
                # Si la colonne existe déjà, on ignore l'erreur
                print(f"ℹ️  Colonne '{col_name}' : Déjà présente ou erreur ignorée.")
        print("🚀 Base de données prête !")

if __name__ == "__main__":
    repair()