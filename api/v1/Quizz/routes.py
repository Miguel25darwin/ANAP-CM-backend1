from fastapi import APIRouter
from api.v1.feed.routes import get_education_feed

router = APIRouter(tags=["Challenges & Quizz"])

@router.get("/")
async def get_quizz():
    return {"message": "Quizz system active. Use /daily for fresh content."}

@router.get("/daily")
async def get_daily_quizzes(lang: str = "fr"):
    """Récupère les quiz du jour générés par l'IA"""
    feed = await get_education_feed(lang)
    return {"quizzes": feed.get("aiQuizzes", [])}
