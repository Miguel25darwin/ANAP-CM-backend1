import requests
import json

BASE_URL = "http://localhost:8000/api/v1"

def test_sms_analysis():
    print("Testing SMS Analysis...")
    payload = {"text": "Gagnez 50Go internet en cliquant ici: http://scam.me", "sender": "+237600000000"}
    try:
        response = requests.post(f"{BASE_URL}/analysis/sms", json=payload)
        print(f"Status: {response.status_code}")
        if response.status_code == 200:
            print(f"Result: {json.dumps(response.json(), indent=2)}")
        else:
            print(f"Error: {response.text}")
    except Exception as e:
        print(f"Connection failed: {e}")

def test_call_analysis():
    print("\nTesting Call Analysis...")
    payload = {"number": "+237677777777"}
    try:
        response = requests.post(f"{BASE_URL}/analysis/call", json=payload)
        print(f"Status: {response.status_code}")
        if response.status_code == 200:
            print(f"Result: {json.dumps(response.json(), indent=2)}")
        else:
            print(f"Error: {response.text}")
    except Exception as e:
        print(f"Connection failed: {e}")

def test_education_feed():
    print("\nTesting Education Feed...")
    try:
        response = requests.get(f"{BASE_URL}/feed/education?lang=fr")
        print(f"Status: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            print(f"Posts: {len(data.get('aiPosts', []))}")
            print(f"Quizzes: {len(data.get('aiQuizzes', []))}")
        else:
            print(f"Error: {response.text}")
    except Exception as e:
        print(f"Connection failed: {e}")

def test_daily_quizz():
    print("\nTesting Daily Quizz...")
    try:
        response = requests.get(f"{BASE_URL}/quizz/daily?lang=fr")
        print(f"Status: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            print(f"Quizzes: {len(data.get('quizzes', []))}")
        else:
            print(f"Error: {response.text}")
    except Exception as e:
        print(f"Connection failed: {e}")

if __name__ == "__main__":
    test_sms_analysis()
    test_call_analysis()
    test_education_feed()
    test_daily_quizz()
