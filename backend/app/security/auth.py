"""Password hashing + login JWTs (distinct secret from capability tokens)."""
from __future__ import annotations

import time

import bcrypt
import jwt

_DUMMY_HASH = bcrypt.hashpw(b"timing-equalizer", bcrypt.gensalt(rounds=12))


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, hashed: str | None) -> bool:
    """Always performs one bcrypt comparison so unknown users are not detectable by timing."""
    target = hashed.encode() if hashed else _DUMMY_HASH
    ok = bcrypt.checkpw(password.encode(), target)
    return ok and hashed is not None


def issue_login_token(secret: str, user_id: int, role: str, ttl_minutes: int) -> str:
    now = int(time.time())
    return jwt.encode(
        {"sub": str(user_id), "role": role, "iat": now, "exp": now + ttl_minutes * 60, "typ": "login"},
        secret, algorithm="HS256",
    )


def decode_login_token(secret: str, token: str) -> int:
    data = jwt.decode(token, secret, algorithms=["HS256"], options={"require": ["exp", "sub"]})
    if data.get("typ") != "login":
        raise jwt.InvalidTokenError("wrong token type")
    return int(data["sub"])
