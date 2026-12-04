import base64
import os
import uuid
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import CryptoError
from app.models.tool import CryptoKeyState, CryptoNonce

NONCE_SIZE = 12


@dataclass(frozen=True)
class Envelope:
    key_version: int
    nonce: bytes
    ciphertext: bytes

    def encode(self) -> bytes:
        return b"v1|%d|%s|%s" % (
            self.key_version,
            base64.b64encode(self.nonce),
            base64.b64encode(self.ciphertext),
        )

    @staticmethod
    def decode(raw: bytes) -> "Envelope":
        try:
            label, version_b, nonce_b, ct_b = raw.split(b"|", 3)
        except ValueError as exc:
            raise CryptoError("Malformed ciphertext envelope.") from exc
        if label != b"v1":
            raise CryptoError("Unsupported envelope version.")
        return Envelope(
            key_version=int(version_b),
            nonce=base64.b64decode(nonce_b),
            ciphertext=base64.b64decode(ct_b),
        )


def build_aad(secret_id: str, key_version: int, purpose: str) -> bytes:
    return f"lonewolf|v1|{secret_id}|{key_version}|{purpose}".encode()


def _master_key(key_version: int) -> bytes:
    import os

    key = os.environ.get(f"LONEWOLF_MASTER_KEY_V{key_version}")
    if key is None:
        raise CryptoError(f"Master key for version {key_version} is not configured.")
    digest = __import__("hashlib").sha256(key.encode()).digest()
    return digest


async def encrypt(
    db: AsyncSession, *, secret_id: str, purpose: str, plaintext: bytes
) -> tuple[bytes, int]:
    stmt = (
        update(CryptoKeyState)
        .where(
            CryptoKeyState.key_version
            == select(CryptoKeyState.key_version)
            .where(CryptoKeyState.status == "active")
            .order_by(CryptoKeyState.key_version.desc())
            .limit(1)
            .scalar_subquery(),
            CryptoKeyState.encrypt_count < CryptoKeyState.encrypt_limit,
        )
        .values(encrypt_count=CryptoKeyState.encrypt_count + 1)
        .returning(CryptoKeyState.key_version, CryptoKeyState.encrypt_count)
    )
    result = await db.execute(stmt)
    row = result.first()
    if row is None:
        raise CryptoError("No active encryption key within its usage limit.")
    key_version, _count = row

    nonce = os.urandom(NONCE_SIZE)
    db.add(CryptoNonce(key_version=key_version, nonce=nonce))
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise CryptoError(
            "Nonce collision detected. Key material must be rotated immediately."
        ) from exc

    key = _master_key(key_version)
    aad = build_aad(secret_id, key_version, purpose)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    envelope = Envelope(key_version=key_version, nonce=nonce, ciphertext=ciphertext)
    return envelope.encode(), key_version


async def decrypt(db: AsyncSession, *, secret_id: str, purpose: str, raw: bytes) -> bytes:
    envelope = Envelope.decode(raw)
    key = _master_key(envelope.key_version)
    aad = build_aad(secret_id, envelope.key_version, purpose)
    try:
        return AESGCM(key).decrypt(envelope.nonce, envelope.ciphertext, aad)
    except Exception as exc:
        raise CryptoError("Decryption failed: ciphertext context mismatch or corruption.") from exc


async def rotate_to_version(db: AsyncSession, new_version: int) -> None:
    await db.execute(
        update(CryptoKeyState)
        .where(CryptoKeyState.status == "active", CryptoKeyState.key_version != new_version)
        .values(status="rotating")
    )
    existing = await db.get(CryptoKeyState, new_version)
    if existing is None:
        _master_key(new_version)
        db.add(CryptoKeyState(key_version=new_version, status="active"))
    else:
        existing.status = "active"
        existing.rotation_progress = None
    await db.commit()


def new_secret_id() -> str:
    return str(uuid.uuid4())
