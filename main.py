from fastapi import FastAPI
from models import URLItem, SMS, AdvancedSMS
from services.url_service import analyze_url
from services.sms_service import analyze_sms
from services.dns_service import analyze_dns
from services.ip_service import analyze_ip
from services.sms_service import analyze_sms_advanced
from pydantic import BaseModel
from typing import Optional

app = FastAPI(title="ANAP-CM", version="1.0")
class SMSRequest(BaseModel):
    sender: Optional[str] = None
    text: str
@app.get("/")
def home():
    return {"message": "ANAP-CM API running"}

@app.post("/analyze/url")
def analyze_url_route(data: URLItem):
    return analyze_url(data.url)

@app.post("/analyze/sms")
def analyze_sms_route(data: SMS):
    return {"sms": data.text, "risk_score": sum(1 for w in ["urgent","compte","bloqué"] if w in data.text.lower())}

@app.post("/analyze/sms/advanced")
def analyze_sms_advanced_route(data: SMSRequest):
    return analyze_sms_advanced(data.sender or "", data.text)


@app.post("/analyze/sms")
def analyze_sms_endpoint(data: dict):
    return analyze_sms(data)
