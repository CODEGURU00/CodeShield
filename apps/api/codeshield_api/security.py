"""Password hashing, JWT access tokens, refresh-token hashing and Fernet encryption."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from .config import get_settings

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
# Pre-computed hash used to equalize timing when an account does not exist.
_DUMMY_HASH = _hasher.hash("codeshield-dummy-password-for-timing")

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
COMMON_PASSWORDS = {
    "password1234",
    "password12345",
    "123456789012",
    "qwertyuiop12",
    "codeshield123",
    "letmein12345",
    "adminadmin12",
}


class PasswordPolicyError(ValueError):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def validate_password_strength(password: str) -> None:
    if not isinstance(password, str):
        raise PasswordPolicyError("Password must be a string.")
    if len(password) < PASSWORD_MIN_LENGTH:
        raise PasswordPolicyError(f"Password must be at least {PASSWORD_MIN_LENGTH} characters long.")
    if len(password) > PASSWORD_MAX_LENGTH:
        raise PasswordPolicyError(f"Password must be at most {PASSWORD_MAX_LENGTH} characters long.")
    if password.lower() in COMMON_PASSWORDS:
        raise PasswordPolicyError("Password is too common. Choose a less predictable passphrase.")
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        raise PasswordPolicyError("Password must combine at least three of: lowercase, uppercase, digits, symbols.")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Verify a password, performing a dummy hash when the account is missing."""
    if not password_hash:
        try:
            _hasher.verify(_DUMMY_HASH, password)
        except Exception:  # noqa: BLE001 - timing equalisation only
            pass
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except Exception:  # noqa: BLE001
        return False


# ---- JWT access tokens -----------------------------------------------------


def create_access_token(user_id: str, *, session_id: str | None = None, ttl_seconds: int | None = None) -> tuple[str, int]:
    settings = get_settings()
    ttl = ttl_seconds or settings.access_token_ttl_seconds
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": user_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
        "type": "access",
        "jti": secrets.token_urlsafe(12),
    }
    if session_id:
        payload["sid"] = session_id
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, ttl


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise ValueError("expired") from exc
    except jwt.InvalidTokenError as exc:
        raise ValueError("invalid") from exc
    if payload.get("type") != "access" or not isinstance(payload.get("sub"), str):
        raise ValueError("invalid")
    return payload


# ---- Opaque tokens (refresh / reset / invitation) --------------------------


def generate_opaque_token(prefix: str = "") -> str:
    return f"{prefix}{secrets.token_urlsafe(48)}"


def hash_opaque_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---- Fernet encryption for integration credentials -------------------------


def _fernet() -> Fernet:
    settings = get_settings()
    key = settings.github_token_encryption_key or settings.encryption_key
    return Fernet(key.encode("ascii") if isinstance(key, str) else key)


def encrypt_secret(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str) -> str | None:
    try:
        return _fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return None


def mask_secret(value: str | None) -> str | None:
    if not value:
        return None
    if len(value) <= 8:
        return "•" * len(value)
    return f"{value[:3]}…{value[-2:]}"


def generate_fernet_key() -> str:
    return Fernet.generate_key().decode("ascii")
