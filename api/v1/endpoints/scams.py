from fastapi import APIRouter

router = APIRouter()

@router.get("/")
async def list_scams():
    return {"message": "Scams endpoint stub"}
