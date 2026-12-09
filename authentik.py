"""Pooled, cached, exact-match Authentik user attribute lookup client."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Optional

import httpx
from cachetools import TTLCache

from config import Settings
from security import normalize_email

logger = logging.getLogger("opensigweave.authentik")


@dataclass
class AuthentikLookupResult:
    """Result returned from Authentik user resolution."""

    user_data: Optional[dict[str, Any]]
    status: str  # "live", "cache_hit", "stale_fallback", "not_found", "unconfigured", "error"


def _extract_attr_value(attributes: dict[str, Any], attr_path: str) -> str:
    """Resolve scalar, list, or dotted attribute paths from Authentik user attributes."""
    if not isinstance(attributes, dict) or not attr_path:
        return ""

    current: Any = attributes
    if attr_path in attributes:
        current = attributes[attr_path]
    else:
        for segment in attr_path.split("."):
            if isinstance(current, dict) and segment in current:
                current = current[segment]
            else:
                return ""

    if isinstance(current, list):
        current = current[0] if current else ""
    if current is None:
        return ""
    text = str(current).strip()
    return "" if text == "None" else text


def extract_template_variables(
    email: str,
    user_record: Optional[dict[str, Any]],
    custom_attrs_config: list[dict[str, str]] | None = None,
    *,
    fallback_first_name: bool = True,
) -> dict[str, str]:
    """Build template variable map from Authentik user/userinfo record and custom attribute mappings."""
    norm_email = email.strip().lower()
    domain_part = norm_email.split("@")[-1] if "@" in norm_email else ""
    record = user_record or {}
    attributes = record.get("attributes") if isinstance(record.get("attributes"), dict) else {}

    given = str(record.get("given_name") or "").strip()
    family = str(record.get("family_name") or "").strip()
    full_name = str(record.get("name") or "").strip()

    if given or family:
        first_name = given
        last_name = family
    elif full_name:
        parts = full_name.split()
        first_name = parts[0] if parts else ""
        last_name = " ".join(parts[1:]) if len(parts) > 1 else ""
    else:
        first_name = ""
        last_name = ""

    if not first_name and fallback_first_name and "@" in norm_email:
        first_name = norm_email.split("@", 1)[0].capitalize()

    variables: dict[str, str] = {
        "first_name": first_name,
        "last_name": last_name,
        "title": _extract_attr_value(attributes, "title"),
        "phone": _extract_attr_value(attributes, "phone"),
        "email": norm_email,
        "domain_name": domain_part,
    }

    for entry in custom_attrs_config or []:
        key = entry.get("key", "").strip()
        attr_path = entry.get("authentik_attr", "").strip()
        if key and attr_path:
            variables[key] = _extract_attr_value(attributes, attr_path)

    return variables


class AuthentikClient:
    """Async pooled HTTP client for Authentik user attributes with TTL + stale fallback cache."""

    def __init__(self, settings: Settings, client: Optional[httpx.AsyncClient] = None) -> None:
        self._settings = settings
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            verify=settings.build_authentik_httpx_verify(),
            timeout=httpx.Timeout(3.5, connect=2.0),
            limits=httpx.Limits(max_keepalive_connections=20, max_connections=50),
        )
        ttl = max(settings.authentik_cache_ttl, 1)
        self._cache_enabled = settings.authentik_cache_ttl > 0
        self._cache: TTLCache[str, Optional[dict[str, Any]]] = TTLCache(maxsize=2048, ttl=ttl)
        self._stale_cache: TTLCache[str, dict[str, Any]] = TTLCache(maxsize=2048, ttl=86400)
        self._role_invalidated_at: TTLCache[str, float] = TTLCache(
            maxsize=4096,
            ttl=max(int(getattr(settings, "session_max_age", 28800) or 28800), 86400),
        )
        self._global_role_invalidated_at: float = 0.0
        self._runtime_token: str = ""

    @property
    def effective_token(self) -> str:
        return self._settings.authentik_api_token or self._runtime_token

    @property
    def is_configured(self) -> bool:
        return bool(self._settings.authentik_url and self.effective_token)

    def set_runtime_token(self, token: str) -> None:
        self._runtime_token = (token or "").strip()
        self._cache.clear()
        self._stale_cache.clear()
        self._role_invalidated_at.clear()
        self._global_role_invalidated_at = 0.0

    @property
    def cache_size(self) -> int:
        return len(self._cache)

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def invalidate(self, email: str, *, mark_role: bool = False) -> None:
        try:
            key = normalize_email(email)
        except ValueError:
            key = email.strip().lower()
        self._cache.pop(key, None)
        if mark_role and key:
            self._stale_cache.pop(key, None)
            self._role_invalidated_at[key] = time.time()

    def invalidate_all(self, *, mark_roles: bool = False) -> None:
        self._cache.clear()
        if mark_roles:
            self._stale_cache.clear()
            self._global_role_invalidated_at = time.time()

    def get_role_invalidated_at(self, email: str, *, persisted_global_epoch: float = 0.0) -> float:
        try:
            key = normalize_email(email)
        except ValueError:
            key = (email or "").strip().lower()
        return max(
            self._global_role_invalidated_at,
            float(persisted_global_epoch or 0.0),
            float(self._role_invalidated_at.get(key, 0.0)),
        )

    async def fetch_user(self, email: str, *, bypass_cache: bool = False) -> AuthentikLookupResult:
        norm_email = normalize_email(email)

        if self._cache_enabled and not bypass_cache and norm_email in self._cache:
            cached = self._cache[norm_email]
            return AuthentikLookupResult(user_data=cached, status="cache_hit" if cached is not None else "not_found")

        if not self.is_configured:
            return AuthentikLookupResult(user_data=None, status="unconfigured")

        url = f"{self._settings.authentik_url}/api/v3/core/users/"
        headers = {
            "Authorization": f"Bearer {self.effective_token}",
            "Accept": "application/json",
        }

        try:
            response = await self._client.get(
                url,
                params={"email": norm_email},
                headers=headers,
            )
            if response.status_code != 200:
                logger.warning("Authentik API returned HTTP %s for user lookup.", response.status_code)
                return self._stale_or_error(norm_email)

            payload = response.json()
            results = payload.get("results", [])
            matched_user: Optional[dict[str, Any]] = None
            if isinstance(results, list):
                for candidate in results:
                    if not isinstance(candidate, dict):
                        continue
                    candidate_email = str(candidate.get("email") or "").strip().lower()
                    if candidate_email == norm_email:
                        raw_groups = candidate.get("groups_obj")
                        parsed_groups: Optional[list[str]] = None
                        if isinstance(raw_groups, list):
                            parsed_groups = [
                                str(g.get("name")).strip()
                                for g in raw_groups
                                if isinstance(g, dict) and g.get("name")
                            ]
                        matched_user = {
                            "name": candidate.get("name", "") or "",
                            "email": candidate_email,
                            "attributes": candidate.get("attributes") if isinstance(candidate.get("attributes"), dict) else {},
                            "groups": parsed_groups,
                            "is_active": bool(candidate.get("is_active", True)),
                        }
                        break

            if self._cache_enabled:
                self._cache[norm_email] = matched_user
            if matched_user is not None:
                self._stale_cache[norm_email] = matched_user
                return AuthentikLookupResult(user_data=matched_user, status="live")
            self._stale_cache.pop(norm_email, None)
            return AuthentikLookupResult(user_data=None, status="not_found")
        except Exception as exc:
            logger.warning("Authentik user lookup request failed: %s", exc.__class__.__name__)
            return self._stale_or_error(norm_email)

    def _stale_or_error(self, norm_email: str) -> AuthentikLookupResult:
        if norm_email in self._stale_cache:
            return AuthentikLookupResult(user_data=self._stale_cache[norm_email], status="stale_fallback")
        return AuthentikLookupResult(user_data=None, status="error")

    async def is_user_in_group(
        self,
        email: str,
        group_name: str,
        *,
        bypass_cache: bool = False,
    ) -> Optional[bool]:
        """Check whether an Authentik user belongs to a specific group, or None if indeterminate."""
        if not self.is_configured or not group_name:
            return None
        lookup = await self.fetch_user(email, bypass_cache=bypass_cache)
        if not lookup.user_data:
            return None
        groups = lookup.user_data.get("groups")
        if not isinstance(groups, list):
            return None
        return group_name in groups

    async def test_connection(self, token_override: Optional[str] = None) -> dict[str, Any]:
        """Verify Authentik API base URL and service token connectivity."""
        if not self._settings.authentik_url:
            return {"ok": False, "status_code": 0, "detail": "AUTHENTIK_URL is not configured."}
        token = (token_override if token_override is not None else self.effective_token).strip()
        if not token:
            return {"ok": False, "status_code": 0, "detail": "Authentik API token is not set."}

        url = f"{self._settings.authentik_url}/api/v3/core/users/"
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            resp = await self._client.get(url, params={"page_size": 1}, headers=headers)
            if resp.status_code == 200:
                return {"ok": True, "status_code": 200, "detail": "Authentik API connection verified cleanly."}
            return {
                "ok": False,
                "status_code": resp.status_code,
                "detail": f"Authentik API returned HTTP {resp.status_code}. Check token permissions (view_user).",
            }
        except Exception as exc:
            return {
                "ok": False,
                "status_code": 0,
                "detail": f"Failed to reach Authentik API: {exc.__class__.__name__}",
            }
