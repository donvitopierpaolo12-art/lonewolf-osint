import pytest

from app.core.crypto import Envelope, build_aad, decrypt, encrypt
from app.core.errors import CryptoError
from app.models import CryptoKeyState, CryptoNonce


async def test_encrypt_decrypt_roundtrip(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", "unit-test-master-key")
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active"))
        await db.commit()
        raw, version = await encrypt(
            db, secret_id="s-1", purpose="tool_credential", plaintext=b"api-key-value"
        )
        await db.commit()
        assert version == 1
        plaintext = await decrypt(db, secret_id="s-1", purpose="tool_credential", raw=raw)
        assert plaintext == b"api-key-value"


async def test_aad_binding_rejects_context_change(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", "unit-test-master-key")
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active"))
        await db.commit()
        raw, _ = await encrypt(db, secret_id="s-1", purpose="tool_credential", plaintext=b"data")
        await db.commit()
        with pytest.raises(CryptoError):
            await decrypt(db, secret_id="s-2", purpose="tool_credential", raw=raw)
        with pytest.raises(CryptoError):
            await decrypt(db, secret_id="s-1", purpose="other_purpose", raw=raw)


async def test_encrypt_limit_enforced(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", "unit-test-master-key")
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active", encrypt_limit=1))
        await db.commit()
        await encrypt(db, secret_id="s-1", purpose="tool_credential", plaintext=b"a")
        await db.commit()
        with pytest.raises(CryptoError):
            await encrypt(db, secret_id="s-2", purpose="tool_credential", plaintext=b"b")


async def test_nonce_collision_detected(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", "unit-test-master-key")
    monkeypatch.setattr(
        "app.core.crypto.os.urandom", lambda n: b"X" * n, raising=True
    )
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active"))
        await db.commit()
        db.add(CryptoNonce(key_version=1, nonce=b"X" * 12))
        await db.commit()
        with pytest.raises(CryptoError):
            await encrypt(db, secret_id="s-1", purpose="tool_credential", plaintext=b"a")


async def test_missing_master_key_fails_closed(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.delenv("LONEWOLF_MASTER_KEY_V1", raising=False)
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active"))
        await db.commit()
        with pytest.raises(CryptoError):
            await encrypt(db, secret_id="s-1", purpose="tool_credential", plaintext=b"a")


def test_envelope_encode_decode_roundtrip():
    envelope = Envelope(key_version=3, nonce=b"n" * 12, ciphertext=b"c" * 16)
    decoded = Envelope.decode(envelope.encode())
    assert decoded == envelope


def test_aad_format():
    assert build_aad("s-1", 2, "tool_credential") == b"lonewolf|v1|s-1|2|tool_credential"
