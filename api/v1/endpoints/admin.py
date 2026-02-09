from fastapi import APIRouter

router = APIRouter()

@router.get("/")
async def admin_panel():
    return {"message": "Admin panel stub"}
