import hmac
import os
from dataclasses import dataclass

import jwt
from fastapi import Header, HTTPException, status

JWT_ALGORITHM = "HS256"


@dataclass(frozen=True)
class AuthContext:
    user_id: int | None
    email: str | None
    is_service: bool = False


def get_auth_context(
    authorization: str | None = Header(default=None),
    x_service_token: str | None = Header(default=None, alias="X-Service-Token"),
) -> AuthContext:
    service_api_key = os.getenv("SERVICE_API_KEY", "").strip()
    if x_service_token and service_api_key and hmac.compare_digest(x_service_token, service_api_key):
        return AuthContext(user_id=None, email=None, is_service=True)

    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = authorization.split(" ", 1)[1].strip()
    secret = os.getenv("JWT_SECRET_KEY")
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="JWT authentication is not configured",
        )

    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "user_id", "exp"]},
        )
        user_id = int(payload["user_id"])
        email = str(payload["sub"]).strip().lower()
    except (jwt.InvalidTokenError, TypeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthContext(user_id=user_id, email=email, is_service=False)
