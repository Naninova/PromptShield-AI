"""
backend/auth.py

Optional Supabase JWT user verification.
- When SUPABASE_URL and SUPABASE_ANON_KEY are set on the backend, Bearer tokens
  are verified against Supabase Auth (/auth/v1/user) to scope logs per user.
- When unconfigured (local development), returns a local workspace user context.
- Never exposes SUPABASE_SERVICE_ROLE_KEY to the frontend.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

import httpx
from fastapi import Header


@dataclass
class AuthContext:
    user_id: str
    email: Optional[str]
    is_authenticated: bool
    auth_mode: str  # "supabase" | "local"


def is_supabase_auth_configured() -> bool:
    return bool(os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_ANON_KEY"))


async def get_current_user(
    authorization: Optional[str] = Header(default=None),
) -> AuthContext:
    """
    Resolve the caller identity from Authorization: Bearer <jwt> if Supabase
    is configured; otherwise return local workspace identity.
    """
    supabase_url = os.getenv("SUPABASE_URL", "").rstrip("/")
    supabase_anon = os.getenv("SUPABASE_ANON_KEY", "")

    if not supabase_url or not supabase_anon:
        return AuthContext(
            user_id="local-workspace",
            email="analyst@promptshield.local",
            is_authenticated=True,
            auth_mode="local",
        )

    if not authorization or not authorization.lower().startswith("bearer "):
        return AuthContext(
            user_id="anonymous-local",
            email=None,
            is_authenticated=False,
            auth_mode="supabase",
        )

    token = authorization.split(" ", 1)[1].strip()
    if not token:
        return AuthContext(
            user_id="anonymous-local",
            email=None,
            is_authenticated=False,
            auth_mode="supabase",
        )

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                f"{supabase_url}/auth/v1/user",
                headers={
                    "Authorization": f"Bearer {token}",
                    "apikey": supabase_anon,
                },
            )
        if resp.status_code == 200:
            data = resp.json()
            return AuthContext(
                user_id=data.get("id", "unknown"),
                email=data.get("email"),
                is_authenticated=True,
                auth_mode="supabase",
            )
    except Exception:
        pass

    return AuthContext(
        user_id="anonymous-local",
        email=None,
        is_authenticated=False,
        auth_mode="supabase",
    )
