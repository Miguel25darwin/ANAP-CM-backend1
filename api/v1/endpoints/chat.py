from fastapi import APIRouter, HTTPException, Body
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import List, Optional
from services.ai_service import AIService

router = APIRouter()

class ChatRequest(BaseModel):
    message: str
    history: Optional[List[dict]] = []
    lang: Optional[str] = "fr"

@router.post("/message")
async def chat_message(payload: ChatRequest):
    """Endpoint classique pour le Chatbot IA"""
    if not payload.message:
        raise HTTPException(status_code=400, detail="Message vide")
    
    response = await AIService.get_chat_response(
        payload.message, 
        payload.history, 
        payload.lang
    )
    return {"response": response}

@router.post("/stream")
async def chat_stream(payload: ChatRequest):
    """Endpoint streaming pour le Chatbot IA"""
    if not payload.message:
        raise HTTPException(status_code=400, detail="Message vide")
    
    return StreamingResponse(
        AIService.get_chat_response_stream(
            payload.message, 
            payload.history, 
            payload.lang
        ),
        media_type="text/event-stream"
    )
