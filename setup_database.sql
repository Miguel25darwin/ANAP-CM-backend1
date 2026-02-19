-- Script de configuration de la base de données ANAP-CM
-- Exécute ce script en tant que superuser PostgreSQL (généralement 'postgres')

-- Créer l'utilisateur s'il n'existe pas déjà
DO
$$
BEGIN
   IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'miguel') THEN
      CREATE USER miguel WITH PASSWORD 'MIGuel25';
   END IF;
END
$$;

-- Créer la base de données si elle n'existe pas
SELECT 'CREATE DATABASE anap_db OWNER miguel'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'anap_db')\gexec

-- Donner tous les privilèges à miguel sur la base de données
GRANT ALL PRIVILEGES ON DATABASE anap_db TO miguel;

-- Se connecter à la base de données anap_db
\c anap_db

-- Donner les privilèges sur le schéma public
GRANT ALL ON SCHEMA public TO miguel;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO miguel;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO miguel;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO miguel;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO miguel;
