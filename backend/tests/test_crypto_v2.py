
import base64

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.crypto import (
    ENVELOPE_V1,
    ENVELOPE_V2,
    Envelope,
    _hkdf_salt,
    _legacy_master_key,
    _master_key,
    build_aad,
    build_aad_v2,
    decrypt,
    encrypt,
)
from app.core.errors import CryptoError
from app.models import CryptoKeyState

TEST_KEY_V1 = "unit-test-master-key"


def test_hkdf_derivation_is_deterministic(monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)
    first = _master_key(1, "tool_credential")
    second = _master_key(1, "tool_credential")
    assert first == second
    assert len(first) == 32


def test_hkdf_key_separation_by_purpose(monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)
    enc_key = _master_key(1, "tool_credential")
    other_key = _master_key(1, "other_purpose")
    assert enc_key != other_key


def test_hkdf_key_differs_from_legacy_sha256(monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)
    assert _master_key(1, "tool_credential") != _legacy_master_key(1)


def test_hkdf_key_differs_by_key_version(monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V2", TEST_KEY_V1 + "-v2")
    assert _master_key(1, "tool_credential") != _master_key(2, "tool_credential")


def test_hkdf_matches_reference_implementation(monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)
    expected = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_hkdf_salt(),
        info=b"lonewolf|v2|enc|tool_credential",
    ).derive(TEST_KEY_V1.encode())
    assert _master_key(1, "tool_credential") == expected


async def test_v2_encrypt_decrypt_roundtrip(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active"))
        await db.commit()
        raw, version = await encrypt(
            db, secret_id="s-1", purpose="tool_credential", plaintext=b"api-key-value"
        )
        await db.commit()
        assert version == 1
        assert raw.startswith(b"v2|")
        plaintext = await decrypt(db, secret_id="s-1", purpose="tool_credential", raw=raw)
        assert plaintext == b"api-key-value"


async def test_v1_envelope_backward_compatible_decryption(
    db_sessionmaker, seed_users, monkeypatch
):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)

    legacy_key = _legacy_master_key(1)
    nonce = b"n" * 12
    aad = build_aad("s-1", 1, "tool_credential")
    ciphertext = AESGCM(legacy_key).encrypt(nonce, b"legacy-secret", aad)
    legacy_raw = b"v1|1|%s|%s" % (
        base64.b64encode(nonce),
        base64.b64encode(ciphertext),
    )

    async with db_sessionmaker() as db:
        plaintext = await decrypt(db, secret_id="s-1", purpose="tool_credential", raw=legacy_raw)
        assert plaintext == b"legacy-secret"


async def test_v1_envelope_never_re_encrypted_as_v1(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active"))
        await db.commit()
        raw, _ = await encrypt(db, secret_id="s-1", purpose="tool_credential", plaintext=b"a")
        await db.commit()
        assert not raw.startswith(b"v1|")


async def test_v2_aad_binding_rejects_context_change(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active"))
        await db.commit()
        raw, _ = await encrypt(db, secret_id="s-1", purpose="tool_credential", plaintext=b"data")
        await db.commit()
        with pytest.raises(CryptoError):
            await decrypt(db, secret_id="s-2", purpose="tool_credential", raw=raw)
        with pytest.raises(CryptoError):
            await decrypt(db, secret_id="s-1", purpose="other_purpose", raw=raw)


async def test_v2_tampering_detected(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.setenv("LONEWOLF_MASTER_KEY_V1", TEST_KEY_V1)
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active"))
        await db.commit()
        raw, _ = await encrypt(db, secret_id="s-1", purpose="tool_credential", plaintext=b"data")
        await db.commit()
        label, version, nonce_b64, ct_b64 = raw.split(b"|", 3)
        tampered_ct = bytearray(base64.b64decode(ct_b64))
        tampered_ct[0] ^= 0xFF
        tampered_raw = b"|".join(
            [label, version, nonce_b64, base64.b64encode(bytes(tampered_ct))]
        )
        with pytest.raises(CryptoError):
            await decrypt(db, secret_id="s-1", purpose="tool_credential", raw=tampered_raw)


def test_malformed_envelopes_rejected():
    with pytest.raises(CryptoError):
        Envelope.decode(b"not-an-envelope")
    with pytest.raises(CryptoError):
        Envelope.decode(b"vX|1|%s|%s" % (base64.b64encode(b"n" * 12), base64.b64encode(b"c")))
    with pytest.raises(CryptoError):
        Envelope.decode(
            b"v2|not-a-number|%s|%s" % (base64.b64encode(b"n" * 12), base64.b64encode(b"c"))
        )


def test_unknown_envelope_version_rejected():
    with pytest.raises(CryptoError, match="Unsupported envelope version."):
        Envelope.decode(b"v9|1|%s|%s" % (base64.b64encode(b"n" * 12), base64.b64encode(b"c")))


async def test_missing_master_key_fails_closed_v2(db_sessionmaker, seed_users, monkeypatch):
    monkeypatch.delenv("LONEWOLF_MASTER_KEY_V1", raising=False)
    async with db_sessionmaker() as db:
        db.add(CryptoKeyState(key_version=1, status="active"))
        await db.commit()
        with pytest.raises(CryptoError):
            await encrypt(db, secret_id="s-1", purpose="tool_credential", plaintext=b"a")
        legacy_raw = b"v1|1|%s|%s" % (base64.b64encode(b"n" * 12), base64.b64encode(b"c"))
        with pytest.raises(CryptoError):
            await decrypt(db, secret_id="s-1", purpose="tool_credential", raw=legacy_raw)


def test_v1_and_v2_aad_formats_distinct():
    assert build_aad("s-1", 2, "tool_credential") == b"lonewolf|v1|s-1|2|tool_credential"
    assert build_aad_v2("s-1", 2, "tool_credential") == b"lonewolf|v2|s-1|2|tool_credential"


def test_envelope_labels():
    assert ENVELOPE_V1 == "v1"
    assert ENVELOPE_V2 == "v2"
