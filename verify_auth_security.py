import requests
import json
import uuid

BASE_URL = "http://localhost:8000/api/v1"

def test_auth_flow():
    email = f"test_{uuid.uuid4().hex[:8]}@example.com"
    password = "SecurePassword123!"
    full_name = "Test User"

    print(f"--- Testing Authentication Flow for {email} ---\n")

    # 1. Register
    print("1. Registering user...")
    reg_payload = {
        "email": email,
        "password": password,
        "full_name": full_name
    }
    reg_res = requests.post(f"{BASE_URL}/auth/register", json=reg_payload)
    print(f"Status: {reg_res.status_code}")
    print(f"Response: {reg_res.text}\n")

    if reg_res.status_code != 200:
        print("Registration failed!")
        return

    # 2. Login Failure (Wrong password)
    print("2. Login with WRONG password...")
    login_data = {
        "username": email,
        "password": "WrongPassword"
    }
    login_res = requests.post(
        f"{BASE_URL}/auth/login/access-token", 
        data=login_data
    )
    print(f"Status (Expected 401): {login_res.status_code}")
    print(f"Response: {login_res.text}\n")

    # 3. Login Success
    print("3. Login with CORRECT password...")
    login_data["password"] = password
    login_res = requests.post(
        f"{BASE_URL}/auth/login/access-token", 
        data=login_data
    )
    print(f"Status (Expected 200): {login_res.status_code}")
    if login_res.status_code == 200:
        token = login_res.json()["access_token"]
        print("SUCCESS: Token received.")
    else:
        print("Login failed!")
        return

    # 4. Access Protected Endpoint
    print("\n4. Accessing protected endpoint (Feed Education)...")
    headers = {"Authorization": f"Bearer {token}"}
    feed_res = requests.get(f"{BASE_URL}/feed/education", headers=headers)
    print(f"Status (Expected 200): {feed_res.status_code}")
    if feed_res.status_code == 200:
        print("SUCCESS: Protected data accessed.")
    else:
        print(f"Access failed: {feed_res.text}")

if __name__ == "__main__":
    test_auth_flow()
