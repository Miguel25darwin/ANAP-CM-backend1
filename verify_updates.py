import sys
import os

# Add backend to path
sys.path.append(os.path.abspath("/home/mi25guel/Documents/ANAP-CM-main/backend"))

print("Testing imports...")

try:
    print("Importing main...")
    import main
    print("Main imported successfully.")
except Exception as e:
    print(f"Failed to import main: {e}")

try:
    print("Importing url_service...")
    from services import url_service
    print("url_service imported successfully.")
except Exception as e:
    print(f"Failed to import url_service: {e}")

try:
    print("Importing ai_service...")
    from services import ai_service
    print("ai_service imported successfully.")
except Exception as e:
    print(f"Failed to import ai_service: {e}")

print("Verification complete.")
