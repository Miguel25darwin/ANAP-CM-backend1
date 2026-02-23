import asyncio
from services.url_service import analyze_url
import os

# Mocking some env vars if needed but they seem to be in .env
# We can load them
from dotenv import load_dotenv
load_dotenv()

async def test():
    urls = [
        "http://testsafebrowsing.appspot.com/s/phishing.html",
        "http://orange-money-paiement.com-security.cm"
    ]
    
    for url in urls:
        print(f"\n--- Testing URL: {url} ---")
        result = await analyze_url(url)
        print("Result Score:", result["score"])
        print("Result Risk:", result["risk"])
        print("Reasons:", result["reason"])
        print("Checks:", result["checks"].keys())

if __name__ == "__main__":
    asyncio.run(test())
