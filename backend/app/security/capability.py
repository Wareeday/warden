"""Per-call capability tokens.

The API (trusted) mints a short-lived JWT for *one* tool call and passes it as a hidden argument
(`auth_token`) to the MCP server. The LLM never sees or controls it. The token binds:
  - who is acting (sub / role),             - which tool may run (tool),
  - which run it belongs to (run_id),       - for WRITE tools: the exact arguments (ah = sha256)
    and the human approval that authorises them (aid).
A hijacked model therefore cannot widen its own privileges, replay a token against another tool,
or change the arguments of an approved action.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass

import jwt

ISS = "copilot-api"
AUD = "mcp-tools"


class CapabilityError(Exception):
    pass


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def hash_args(args: dict) -> str:
    clean = {k: v for k, v in args.items() if k != "auth_token"}
    return hashlib.sha256(canonical_json(clean).encode()).hexdigest()


@dataclass(frozen=True)
class Claims:
    sub: int
    email: str
    role: str
    tool: str
    run_id: str
    args_hash: str | None
    approval_id: str | None
    jti: str


def mint(
    secret: str, *, user_id: int, email: str, role: str, tool: str, run_id: str,
    args_hash: str | None = None, approval_id: str | None = None, ttl: int = 60,
) -> str:
    now = int(time.time())
    payload = {
        "iss": ISS, "aud": AUD, "iat": now, "exp": now + ttl, "jti": uuid.uuid4().hex,
        "sub": str(user_id), "email": email, "role": role, "tool": tool, "run_id": run_id,
    }
    if args_hash:
        payload["ah"] = args_hash
    if approval_id:
        payload["aid"] = approval_id
    return jwt.encode(payload, secret, algorithm="HS256")


def verify(secret: str, token: str, expected_tool: str) -> Claims:
    try:
        data = jwt.decode(
            token, secret, algorithms=["HS256"], audience=AUD, issuer=ISS,
            options={"require": ["exp", "iat", "sub", "tool", "aud", "iss"]},
        )
    except jwt.ExpiredSignatureError as e:
        raise CapabilityError("token expired") from e
    except jwt.PyJWTError as e:
        raise CapabilityError("invalid token") from e
    if data["tool"] != expected_tool:
        raise CapabilityError("token was issued for a different tool")
    return Claims(
        sub=int(data["sub"]), email=data.get("email", ""), role=data.get("role", ""),
        tool=data["tool"], run_id=data.get("run_id", "unknown"), args_hash=data.get("ah"),
        approval_id=data.get("aid"), jti=data.get("jti", ""),
    )
