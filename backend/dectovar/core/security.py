"""Passwords (Argon2id), access tokens (JWT, HS256), opaque refresh tokens, sensor keys, WebSocket tickets."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from dectovar.core.config import get_settings

_ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)  # argon2id is the library default
# A fixed hash used to spend the same time on unknown accounts as on wrong passwords.
_DUMMY_HASH = _ph.hash("dummy-password-for-timing-equalisation")

ALGORITHM = "HS256"
ISSUER = "dectovar"


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _ph.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


async def ahash_password(password: str) -> str:
    """Argon2 is CPU-bound; run it in a thread so the single worker's event loop keeps serving."""
    return await asyncio.to_thread(hash_password, password)


async def averify_password(password_hash: str | None, password: str) -> bool:
    return await asyncio.to_thread(verify_password, password_hash, password)


def needs_rehash(password_hash: str) -> bool:
    return _ph.check_needs_rehash(password_hash)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_opaque_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def new_sensor_key() -> tuple[str, str, str]:
    """Returns (key, sha256 hash, display prefix). Only the hash is stored."""
    key = "dvs_" + secrets.token_urlsafe(32)
    return key, sha256_hex(key), key[:10]


@dataclass(frozen=True)
class AccessClaims:
    user_id: uuid.UUID
    session_id: uuid.UUID
    issued_at: datetime


def create_access_token(user_id: uuid.UUID, session_id: uuid.UUID) -> tuple[str, int]:
    s = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "sid": str(session_id),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=s.access_ttl_s)).timestamp()),
        "iss": ISSUER,
        "typ": "access",
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(payload, s.secret_key, algorithm=ALGORITHM), s.access_ttl_s


def decode_access_token(token: str) -> AccessClaims | None:
    try:
        p = jwt.decode(
            token,
            get_settings().secret_key,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            options={"require": ["exp", "iat", "sub", "sid", "iss"]},
        )
    except jwt.PyJWTError:
        return None
    if p.get("typ") != "access":
        return None
    try:
        return AccessClaims(uuid.UUID(p["sub"]), uuid.UUID(p["sid"]), datetime.fromtimestamp(p["iat"], UTC))
    except (ValueError, KeyError):
        return None


class TicketStore:
    """Single-use WebSocket tickets, kept in memory (one API worker by design)."""

    def __init__(self) -> None:
        self._tickets: dict[str, tuple[uuid.UUID, uuid.UUID, float]] = {}

    def issue(self, user_id: uuid.UUID, session_id: uuid.UUID, ttl_s: int) -> str:
        self._sweep()
        ticket = secrets.token_urlsafe(32)
        self._tickets[sha256_hex(ticket)] = (user_id, session_id, time.monotonic() + ttl_s)
        return ticket

    def redeem(self, ticket: str) -> tuple[uuid.UUID, uuid.UUID] | None:
        entry = self._tickets.pop(sha256_hex(ticket), None)
        if entry is None:
            return None
        user_id, session_id, expires = entry
        return (user_id, session_id) if time.monotonic() <= expires else None

    def _sweep(self) -> None:
        now = time.monotonic()
        if len(self._tickets) > 1000:
            for k in [k for k, (_, _, exp) in self._tickets.items() if exp < now]:
                self._tickets.pop(k, None)


tickets = TicketStore()


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
