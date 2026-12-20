"""
backend/storage.py

Security event persistence layer.
Supports:
1. Supabase PostgreSQL (via PostgREST API using backend-only SUPABASE_SERVICE_ROLE_KEY)
2. Local JSON fallback (data/security_logs.json) when Supabase env vars are not set.

Raw secrets and full PII are never stored in either backend.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
LOGS_FILE = DATA_DIR / "security_logs.json"


class SecurityLogStore:
    """Unified storage interface for security events."""

    def __init__(self) -> None:
        self.supabase_url = os.getenv("SUPABASE_URL", "").rstrip("/")
        self.service_role_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
        self.table_name = os.getenv("SUPABASE_EVENTS_TABLE", "security_events")

    @property
    def using_supabase(self) -> bool:
        return bool(self.supabase_url and self.service_role_key)

    def _ensure_local_file(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not LOGS_FILE.exists():
            LOGS_FILE.write_text("[]", encoding="utf-8")

    def _read_local(self) -> List[Dict[str, Any]]:
        self._ensure_local_file()
        try:
            raw = LOGS_FILE.read_text(encoding="utf-8").strip()
            data = json.loads(raw) if raw else []
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _write_local(self, items: List[Dict[str, Any]]) -> None:
        self._ensure_local_file()
        LOGS_FILE.write_text(json.dumps(items, indent=2), encoding="utf-8")

    async def save_event(
        self, entry: Dict[str, Any], user_id: Optional[str] = None
    ) -> Dict[str, Any]:
        record = dict(entry)
        if user_id:
            record["user_id"] = user_id

        if self.using_supabase:
            try:
                async with httpx.AsyncClient(timeout=6.0) as client:
                    resp = await client.post(
                        f"{self.supabase_url}/rest/v1/{self.table_name}",
                        headers={
                            "apikey": self.service_role_key,
                            "Authorization": f"Bearer {self.service_role_key}",
                            "Content-Type": "application/json",
                            "Prefer": "return=representation",
                        },
                        json=record,
                    )
                    if resp.status_code in (200, 201):
                        data = resp.json()
                        return data[0] if isinstance(data, list) and data else record
            except Exception:
                # Fall back to local storage if Supabase is temporarily unreachable
                pass

        items = self._read_local()
        items.append(record)
        self._write_local(items)
        return record

    async def list_events(
        self, user_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        if self.using_supabase:
            try:
                params: Dict[str, str] = {"select": "*", "order": "timestamp.desc"}
                if user_id and user_id not in ("local-workspace", "anonymous-local"):
                    params["user_id"] = f"eq.{user_id}"
                async with httpx.AsyncClient(timeout=6.0) as client:
                    resp = await client.get(
                        f"{self.supabase_url}/rest/v1/{self.table_name}",
                        headers={
                            "apikey": self.service_role_key,
                            "Authorization": f"Bearer {self.service_role_key}",
                        },
                        params=params,
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        if isinstance(data, list):
                            return data
            except Exception:
                pass

        items = self._read_local()
        if user_id and user_id not in ("local-workspace", "anonymous-local"):
            items = [i for i in items if i.get("user_id") in (user_id, None, "local-workspace")]
        # Return most recent first
        return list(reversed(items))

    async def clear_events(self, user_id: Optional[str] = None) -> None:
        if self.using_supabase:
            try:
                params: Dict[str, str] = {}
                if user_id and user_id not in ("local-workspace", "anonymous-local"):
                    params["user_id"] = f"eq.{user_id}"
                else:
                    params["request_id"] = "neq.__none__"
                async with httpx.AsyncClient(timeout=6.0) as client:
                    await client.delete(
                        f"{self.supabase_url}/rest/v1/{self.table_name}",
                        headers={
                            "apikey": self.service_role_key,
                            "Authorization": f"Bearer {self.service_role_key}",
                        },
                        params=params,
                    )
            except Exception:
                pass

        self._write_local([])
