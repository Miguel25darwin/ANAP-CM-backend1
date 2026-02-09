from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from core.database import get_db
from api.deps import get_current_user
from models.user import User
from services.payement_service import PaymentService

router = APIRouter(prefix="/payment", tags=["Paiements"])

@router.post("/subscribe/premium")
async def subscribe_premium(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Lance le processus d'abonnement (2000 FCFA / mois)"""
    # 1. On crée la transaction
    transaction = await PaymentService.create_transaction(
        amount=2000, 
        user_email=current_user.email,
        phone=current_user.phone_number
    )
    
    return {"payment_url": transaction.get("url"), "message": "Redirigez l'utilisateur vers cette URL"}

@router.post("/webhook")
async def payment_webhook(data: dict, db: Session = Depends(get_db)):
    """Cette route est appelée par Orange/MTN quand le paiement est fini"""
    if data.get("status") == "ACCEPTED":
        # On retrouve l'utilisateur et on le passe en PREMIUM
        user_email = data.get("customer_email")
        user = db.query(User).filter(User.email == user_email).first()
        if user:
            user.is_premium = True
            # On peut aussi ajouter +30 jours à une date d'expiration
            db.commit()
            return {"status": "success"}
    
    return {"status": "failed"}
