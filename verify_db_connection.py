import sys
import os
from sqlalchemy import create_engine, text
from dotenv import load_dotenv

load_dotenv()

database_url = os.getenv("DATABASE_URL")
if not database_url:
    print("Error: DATABASE_URL not set in .env")
    sys.exit(1)

print(f"Testing connection to: {database_url}")

try:
    engine = create_engine(database_url)
    with engine.connect() as connection:
        result = connection.execute(text("SELECT 1"))
        print("\nSUCCESS: Connection confirmed!")
        print(f"Database version: {connection.execute(text('SELECT version()')).scalar()}")
except Exception as e:
    print(f"\nFAILURE: Could not connect to database.")
    print(f"Error details: {e}")
    sys.exit(1)
