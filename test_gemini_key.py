import os
import asyncio
from google import genai
from dotenv import load_dotenv

load_dotenv()
api_key = os.getenv("GOOGLE_API_KEY") or os.getenv("GEMINI_API_KEY")
print(f"Testing key: {api_key[:10]}..." if api_key else "No API key found")

async def test():
    if not api_key:
        print("Please set GOOGLE_API_KEY or GEMINI_API_KEY in Atlantic .env")
        return
        
    client = genai.Client(api_key=api_key)
    try:
        response = await client.aio.models.generate_content(
            model='gemini-2.0-flash',
            contents="Hello"
        )
        print("Success! Response text:", response.text)
    except Exception as e:
        print("Failed! Error:", e)

if __name__ == "__main__":
    asyncio.run(test())
