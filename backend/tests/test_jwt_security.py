import base64
import json
import time
import uuid

import jwt as pyjwt
import pytest

from app.core.config import get_settings
from app.core.security import (
    JWT_AUDIENCE,
    JWT_ISSUER,
    create_access_token,
    decode_access_token,
)

USER_ID = str(uuid.uuid4())
SESSION_ID = str(uuid.uuid4())


def _base_claims(**overrides: object) -> dict[str, object]:
    now = int(time.time())
    claims: dict[str, object] = {
        "sub": USER_ID,
        "role": "admin",
        "sid": SESSION_ID,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + 300,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
    }
    claims.update(overrides)
    return claims


def _encode(
    claims: dict[str, object] | None = None,
    key: str | None = None,
    alg: str | None = None,
) -> str:
    settings = get_settings()
    if claims is None:
        claims = _base_claims()
    return pyjwt.encode(
        claims,
        key if key is not None else settings.jwt_secret,
        algorithm=alg if alg is not None else settings.jwt_algorithm,
    )


def test_valid_token_decodes_with_issuer_and_audience():
    token, expires = create_access_token(
        user_id=USER_ID, role="admin", session_id=SESSION_ID
    )
    payload = decode_access_token(token)
    assert payload["sub"] == USER_ID
    assert payload["sid"] == SESSION_ID
    assert payload["iss"] == JWT_ISSUER
    assert payload["aud"] == JWT_AUDIENCE
    assert expires.timestamp() == pytest.approx(payload["exp"], abs=1)


def test_expired_token_rejected():
    token = _encode(_base_claims(exp=int(time.time()) - 10))
    with pytest.raises(pyjwt.ExpiredSignatureError):
        decode_access_token(token)


def test_malformed_token_rejected():
    with pytest.raises(pyjwt.DecodeError):
        decode_access_token("not-a-jwt")


def test_wrong_signature_rejected():
    token = _encode(key="another-secret-0123456789abcdef0123456789abcdef")
    with pytest.raises(pyjwt.InvalidSignatureError):
        decode_access_token(token)


def test_alg_none_rejected():
    token = pyjwt.encode(_base_claims(), key="", algorithm="none")
    with pytest.raises(pyjwt.InvalidAlgorithmError):
        decode_access_token(token)


@pytest.mark.filterwarnings("ignore::jwt.InsecureKeyLengthWarning")
def test_hs512_rejected():
    token = _encode(alg="HS512")
    with pytest.raises(pyjwt.InvalidAlgorithmError):
        decode_access_token(token)


def test_wrong_issuer_rejected():
    token = _encode(_base_claims(iss="https://evil.example"))
    with pytest.raises(pyjwt.InvalidIssuerError):
        decode_access_token(token)


def test_wrong_audience_rejected():
    token = _encode(_base_claims(aud="another-service"))
    with pytest.raises(pyjwt.InvalidAudienceError):
        decode_access_token(token)


def test_missing_issuer_and_audience_rejected():
    claims = _base_claims()
    del claims["iss"]
    del claims["aud"]
    token = _encode(claims)
    with pytest.raises(pyjwt.MissingRequiredClaimError):
        decode_access_token(token)


def test_tampered_payload_rejected():
    token = _encode()
    header, payload_b64, signature = token.split(".")
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    payload = json.loads(base64.urlsafe_b64decode(padded))
    payload["sub"] = str(uuid.uuid4())
    forged = (
        base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    )
    with pytest.raises(pyjwt.InvalidSignatureError):
        decode_access_token(f"{header}.{forged}.{signature}")


async def test_expired_token_is_401_on_protected_endpoint(client, seed_users):
    token = _encode(_base_claims(exp=int(time.time()) - 10))
    response = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 401


async def test_wrongly_signed_token_is_401_on_protected_endpoint(client, seed_users):
    token = _encode(key="another-secret-0123456789abcdef0123456789abcdef")
    response = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 401
