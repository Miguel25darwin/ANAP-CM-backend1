import os
import logging
from dotenv import load_dotenv

load_dotenv(dotenv_path="/home/miguel/ANAP-CM/backend/.env")
SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY")

logger = logging.getLogger("anap_cm")
handler = logging.StreamHandler()
fmt = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
handler.setFormatter(fmt)
logger.addHandler(handler)
logger.setLevel(logging.INFO)
