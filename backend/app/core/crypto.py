import base64
import hashlib
import os
import uuid
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import CryptoError
from app.models.tool import CryptoKeyState, CryptoNonce

NONCE_SIZE = 12
ENVELOPE_V1 = "v1"
ENVELOPE_V2 = "v2"
HKDF_SALT_DEFAULT = b"lonewolf-osint-hkdf-salt-v2"


@dataclass(frozen=True)
class Envelope:
    key_version: int
    nonce: bytes
    ciphertext: bytes
    label: str = ENVELOPE_V1

    def encode(self) -> bytes:
        return b"%s|%d|%s|%s" % (
            self.label.encode(),
            self.key_version,
            base64.b64encode(self.nonce),
            base64.b64encode(self.ciphertext),
        )

    @staticmethod
    def decode(raw: bytes) -> "Envelope":
        try:
            label, version_b, nonce_b, ct_b = raw.split(b"|", 3)
            key_version = int(version_b)
        except ValueError as exc:
            raise CryptoError("Malformed ciphertext envelope.") from exc
        label_str = label.decode(errors="replace")
        if label_str not in (ENVELOPE_V1, ENVELOPE_V2):
            raise CryptoError("Unsupported envelope version.")
        return Envelope(
            label=label_str,
            key_version=key_version,
            nonce=base64.b64decode(nonce_b),
            ciphertext=base64.b64decode(ct_b),
        )


def build_aad(secret_id: str, key_version: int, purpose: str) -> bytes:
    return f"lonewolf|v1|{secret_id}|{key_version}|{purpose}".encode()


def build_aad_v2(secret_id: str, key_version: int, purpose: str) -> bytes:
    return f"lonewolf|v2|{secret_id}|{key_version}|{purpose}".encode()


def _key_material(key_version: int) -> bytes:
    key = os.environ.get(f"LONEWOLF_MASTER_KEY_V{key_version}")
    if key is None:
        raise CryptoError(f"Master key for version {key_version} is not configured.")
    return key.encode()


def _legacy_master_key(key_version: int) -> bytes:
    return hashlib.sha256(_key_material(key_version)).digest()


def _hkdf_salt() -> bytes:
    configured = os.environ.get("LONEWOLF_HKDF_SALT")
    return configured.encode() if configured else HKDF_SALT_DEFAULT


def _master_key(key_version: int, purpose: str) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_hkdf_salt(),
        info=f"lonewolf|v2|enc|{purpose}".encode(),
    )
    return hkdf.derive(_key_material(key_version))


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

    key = _master_key(key_version, purpose)
    aad = build_aad_v2(secret_id, key_version, purpose)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    envelope = Envelope(
        label=ENVELOPE_V2, key_version=key_version, nonce=nonce, ciphertext=ciphertext
    )
    return envelope.encode(), key_version


async def decrypt(db: AsyncSession, *, secret_id: str, purpose: str, raw: bytes) -> bytes:
    envelope = Envelope.decode(raw)
    if envelope.label == ENVELOPE_V2:
        key = _master_key(envelope.key_version, purpose)
        aad = build_aad_v2(secret_id, envelope.key_version, purpose)
    else:
        key = _legacy_master_key(envelope.key_version)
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
        _key_material(new_version)
        db.add(CryptoKeyState(key_version=new_version, status="active"))
    else:
        existing.status = "active"
        existing.rotation_progress = None
    await db.commit()


def new_secret_id() -> str:
    return str(uuid.uuid4())
