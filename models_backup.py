from pydantic import BaseModel
from typing import Optional, List, Dict, Any

class URLItem(BaseModel):
    url: str

class SMS(BaseModel):
    text: str

class AdvancedSMS(BaseModel):
    sender: Optional[str] = None
    text: str

class URLCheckResult(BaseModel):
    url: str
    domain: Optional[str]
    risk: str
    score: int
    checks: Optional[Dict[str, Any]] = {}
    reason: Optional[List[str]] = []


