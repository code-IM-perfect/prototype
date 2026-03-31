"""RBAC authentication module. Handles login, register, session management."""

import os
import hashlib
import secrets
from functools import wraps
from datetime import datetime
from typing import Optional

import bcrypt
from fastapi import Request, HTTPException
from fastapi.responses import RedirectResponse

SECRET_KEY = os.environ.get("QPSS_SECRET_KEY", secrets.token_hex(32))
SESSION_COOKIE = "qpss_session"


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except Exception:
        return False


def create_session_token(user_id: int, username: str, role: str) -> str:
    """Create a signed session token (base64 encoded)."""
    import base64, json

    payload = {
        "uid": user_id,
        "user": username,
        "role": role,
        "ts": int(datetime.utcnow().timestamp()),
    }
    data = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    sig = hashlib.sha256(f"{data}{SECRET_KEY}".encode()).hexdigest()[:32]
    return f"{data}.{sig}"


def parse_session_token(token: str) -> Optional[dict]:
    """Parse and verify a session token."""
    import base64, json

    try:
        data, sig = token.rsplit(".", 1)
        expected = hashlib.sha256(f"{data}{SECRET_KEY}".encode()).hexdigest()[:32]
        if sig != expected:
            return None
        return json.loads(base64.urlsafe_b64decode(data))
    except Exception:
        return None


def get_current_user(request: Request, db=None) -> Optional[dict]:
    """Get current user from session cookie."""
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    return parse_session_token(token)


def require_auth(request: Request):
    """Get current user or redirect to login. Returns user dict or RedirectResponse."""
    user = get_current_user(request)
    if not user:
        return None
    return user


def require_role(*roles):
    """Decorator: require specific role(s)."""

    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            request = kwargs.get("request") or (
                args[0] if args and isinstance(args[0], Request) else None
            )
            if request:
                user = get_current_user(request)
                if not user:
                    raise HTTPException(status_code=401, detail="Not authenticated")
                if user.get("role") not in roles:
                    raise HTTPException(
                        status_code=403, detail="Insufficient permissions"
                    )
            return await func(*args, **kwargs)

        return wrapper

    return decorator
