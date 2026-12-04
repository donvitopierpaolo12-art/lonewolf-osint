import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ToolStatus(enum.StrEnum):
    available = "available"
    requires_config = "requires_config"
    disabled = "disabled"
    unavailable = "unavailable"
    error = "error"


class AuthType(enum.StrEnum):
    none = "none"
    api_key = "api_key"
    oauth = "oauth"
    service_account = "service_account"


class Tool(Base):
    __tablename__ = "tools"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    category: Mapped[str] = mapped_column(String(64), index=True)
    provider: Mapped[str] = mapped_column(String(64), index=True)
    description: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    capabilities: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    auth_type: Mapped[AuthType] = mapped_column(
        Enum(AuthType, name="tool_auth_type", native_enum=False), default=AuthType.none
    )
    required_config: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    rate_limit: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    timeout_s: Mapped[int] = mapped_column(Integer, default=30)
    status: Mapped[ToolStatus] = mapped_column(
        Enum(ToolStatus, name="tool_status", native_enum=False), default=ToolStatus.requires_config
    )
    docs_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    manifest_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    enabled: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class Secret(Base):
    __tablename__ = "secrets"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    tool_id: Mapped[str] = mapped_column(
        ForeignKey("tools.id", ondelete="CASCADE"), index=True
    )
    purpose: Mapped[str] = mapped_column(String(64), default="tool_credential")
    key_version: Mapped[int] = mapped_column(Integer)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CryptoKeyState(Base):
    __tablename__ = "crypto_key_state"

    key_version: Mapped[int] = mapped_column(Integer, primary_key=True)
    algorithm: Mapped[str] = mapped_column(String(32), default="AES-256-GCM")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    encrypt_count: Mapped[int] = mapped_column(BigInteger, default=0)
    encrypt_limit: Mapped[int] = mapped_column(BigInteger, default=2**63 - 1)
    status: Mapped[str] = mapped_column(String(16), default="active")
    rotation_progress: Mapped[str | None] = mapped_column(String(64), nullable=True)


class CryptoNonce(Base):
    __tablename__ = "crypto_nonces"
    __table_args__ = (UniqueConstraint("key_version", "nonce", name="uq_crypto_nonce"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    key_version: Mapped[int] = mapped_column(Integer, index=True)
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
