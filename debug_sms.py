from services.sms_service import analyze_sms_advanced
import json

def test_bonjour():
    # Test avec un expéditeur vide ou quelconque
    result = analyze_sms_advanced(sender="Unknown", text="bonjour")
    print(f"--- ANALYSE DE 'bonjour' ---")
    print(json.dumps(result, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    test_bonjour()
