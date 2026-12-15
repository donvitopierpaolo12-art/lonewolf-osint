from pydantic import BaseModel, ConfigDict, EmailStr, Field


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class AccessOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int


class MeOut(BaseModel):
    id: str
    email: EmailStr
    role: str


class UserCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    role: str = Field(pattern="^(admin|analyst|viewer)$")


class UserOut(BaseModel):
    id: str
    email: EmailStr
    role: str
    is_active: bool


class SimpleOut(BaseModel):
    ok: bool = True
