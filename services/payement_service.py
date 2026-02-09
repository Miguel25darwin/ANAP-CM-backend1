class PaymentService:
    @staticmethod
    async def create_transaction(amount: int, user_email: str, phone: str = None):
        """
        Crée une transaction de paiement (Stub).
        Retourne une URL de paiement fictive.
        """
        print(f"Création transaction: {amount} FCFA pour {user_email} (Tel: {phone})")
        return {
            "url": "https://sandbox.cinetpay.com/payment/123456", # URL fictive
            "transaction_id": "tx_stub_123456",
            "status": "PENDING"
        }
