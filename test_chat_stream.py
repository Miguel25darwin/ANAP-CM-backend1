import requests
import json
import os

# Configuration
API_URL = "http://127.0.0.1:8000/api/v1"
EMAIL = "test_cyber@anap.cm"
PASSWORD = "password123"

def test_chat_stream():
    print("\n--- Testing Chat Stream ---")
    
    # 1. Login to get token
    login_data = {"username": EMAIL, "password": PASSWORD}
    response = requests.post(f"{API_URL}/auth/login/access-token", data=login_data)
    if response.status_code != 200:
        print("Login failed. Make sure verify_auth_security.py was run or user exists.")
        return
    token = response.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Call Stream
    payload = {
        "message": "Quels sont les risques du Mobile Money au Cameroun ?",
        "lang": "fr"
    }
    
    print("Response: ", end="", flush=True)
    with requests.post(f"{API_URL}/chat/stream", json=payload, headers=headers, stream=True) as r:
        if r.status_code != 200:
            print(f"Error: {r.status_code} - {r.text}")
            return
            
        for chunk in r.iter_content(chunk_size=None):
            if chunk:
                print(chunk.decode(), end="", flush=True)
    print("\n--- Stream Test Complete ---")

if __name__ == "__main__":
    test_chat_stream()
