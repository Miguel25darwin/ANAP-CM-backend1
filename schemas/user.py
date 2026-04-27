from pydantic import BaseModel, EmailStr, HttpUrl, model_validator
from typing import Optional, List
from datetime import date, datetime

class ScamPostSimple(BaseModel):
    id: int
    title: str
    content: str
    risk_level: str
    created_at: datetime

    class Config:
        from_attributes = True

class AnalysisHistoryResponse(BaseModel):
    id: int
    type: str
    content: str
    score: int
    risk_level: str
    created_at: datetime

    class Config:
        from_attributes = True

class UserLogin(BaseModel):
    email: str
    password: str

    class Config:
        from_attributes = True

class UserCreate(BaseModel):
    email: Optional[EmailStr] = None
    phone_number: str
    password: str
    full_name: str

    @model_validator(mode='after')
    def check_email_or_phone(self) -> 'UserCreate':
        if not self.email and not self.phone_number:
            raise ValueError("Un numéro de téléphone est obligatoire.")
        return self

    class Config:
        from_attributes = True

class UserUpdate(BaseModel):
    full_name: Optional[str] = None
    email: Optional[EmailStr] = None
    phone_number: Optional[str] = None
    password: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    profession: Optional[str] = None
    birth_date: Optional[date] = None
    bio: Optional[str] = None
    profile_image_url: Optional[str] = None
    two_factor_enabled: Optional[bool] = None
    biometric_enabled: Optional[bool] = None
    is_public: Optional[bool] = None
    sms_interception_enabled: Optional[bool] = None
    realtime_protection_enabled: Optional[bool] = None

    class Config:
        from_attributes = True

class UserPasswordUpdate(BaseModel):
    old_password: str
    new_password: str

    class Config:
        from_attributes = True

class UserSettingsUpdateRequest(BaseModel):
    sms_interception_enabled: Optional[bool] = None
    realtime_protection_enabled: Optional[bool] = None
    notifications_enabled: Optional[bool] = None
    two_factor_enabled: Optional[bool] = None
    biometric_enabled: Optional[bool] = None

    class Config:
        extra = "ignore"
        from_attributes = True

class UserSettingsResponse(BaseModel):
    two_factor_enabled: bool
    biometric_enabled: bool
    is_public: bool
    sms_interception_enabled: bool
    realtime_protection_enabled: bool
    notifications_enabled: bool

    class Config:
        from_attributes = True

class UserResponse(BaseModel):
    id: int
    email: Optional[EmailStr] = None
    full_name: str
    phone_number: str
    is_active: bool
    is_premium: bool = False
    points: int = 0
    country: Optional[str] = None
    city: Optional[str] = None
    profession: Optional[str] = None
    birth_date: Optional[date] = None
    bio: Optional[str] = None
    profile_image_url: Optional[str] = None
    two_factor_enabled: bool = False
    biometric_enabled: bool = False
    is_public: bool = True

    class Config:
        from_attributes = True

class UserProfileSynthesisResponse(UserResponse):
    posts_count: int
    recent_analyses: List[AnalysisHistoryResponse]
    recent_posts: List[ScamPostSimple]

    class Config:
        from_attributes = True

class Token(BaseModel):
    access_token: str
    token_type: str

    class Config:
        from_attributes = True
