"""Authentication and user profile schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from ..models import UserRole


class UserRegisterRequest(BaseModel):
    """Registration payload with validated email, password length, and role."""

    email: EmailStr
    password: str = Field(min_length=8, max_length=72)
    role: UserRole = UserRole.USER

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class UserLoginRequest(BaseModel):
    """Credentials payload for JWT login."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=72)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class UserResponse(BaseModel):
    """Public user representation omitting password_hash."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    role: UserRole
    created_at: datetime


class UserRoleUpdateRequest(BaseModel):
    """Admin-only role reassignment payload."""

    role: UserRole


class TokenResponse(BaseModel):
    """JWT login response containing bearer token and authenticated user."""

    access_token: str
    token_type: str = "bearer"
    user: UserResponse
