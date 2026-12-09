"""Self-update status checking (GitHub Releases / commits) and bare-metal systemd request queuing."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

import httpx

from config import APP_VERSION, GITHUB_REPO, Settings
from database import utc_now_iso
from security import validate_git_ref

_BASE_DIR = Path(__file__).resolve().parent


def parse_semver_tuple(tag: str) -> Optional[tuple[tuple[int, ...], str]]:
    """Parse tag like 'v3.1.0' or '3.1.0-rc.1' into ((3, 1, 0), prerelease_suffix)."""
    cleaned = (tag or "").strip()
    if cleaned.startswith("v"):
        cleaned = cleaned[1:]
    if not cleaned:
        return None
    core, _, pre = cleaned.partition("-")
    parts = core.split(".")
    if len(parts) < 2 or not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts), pre


def is_newer_semver(candidate_tag: str, current_version: str) -> bool:
    """Return True if candidate_tag represents a strictly newer version than current_version."""
    cand = parse_semver_tuple(candidate_tag)
    curr = parse_semver_tuple(current_version)
    if not cand or not curr:
        return False
    cand_nums, cand_pre = cand
    curr_nums, curr_pre = curr
    max_len = max(len(cand_nums), len(curr_nums))
    c1 = cand_nums + (0,) * (max_len - len(cand_nums))
    c2 = curr_nums + (0,) * (max_len - len(curr_nums))
    if c1 != c2:
        return c1 > c2
    if curr_pre and not cand_pre:
        return True
    return False


def _read_git_head_sha(repo_dir: Path) -> str:
    """Resolve current commit SHA directly from .git/HEAD without spawning git."""
    dot_git = repo_dir / ".git"
    git_dir: Optional[Path] = None
    if dot_git.is_dir():
        git_dir = dot_git
    elif dot_git.is_file():
        try:
            first_line = dot_git.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
            if first_line.lower().startswith("gitdir:"):
                raw_path = first_line.split(":", 1)[1].strip()
                cand = Path(raw_path)
                git_dir = cand if cand.is_absolute() else (repo_dir / cand).resolve()
        except Exception:
            git_dir = None
    if not git_dir or not git_dir.is_dir():
        return ""

    head_file = git_dir / "HEAD"
    if not head_file.is_file():
        return ""
    try:
        head_text = head_file.read_text(encoding="utf-8", errors="ignore").strip()
    except Exception:
        return ""

    if re.match(r"^[0-9a-fA-F]{40}$", head_text):
        return head_text.lower()

    if head_text.lower().startswith("ref:"):
        ref_name = head_text.split(":", 1)[1].strip()
        if not ref_name or ".." in ref_name or ref_name.startswith("/"):
            return ""
        ref_path = git_dir / ref_name
        if ref_path.is_file():
            try:
                sha = ref_path.read_text(encoding="utf-8", errors="ignore").strip()
                if re.match(r"^[0-9a-fA-F]{40}$", sha):
                    return sha.lower()
            except Exception:
                pass
        packed_refs = git_dir / "packed-refs"
        if packed_refs.is_file():
            try:
                for line in packed_refs.read_text(encoding="utf-8", errors="ignore").splitlines():
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#") or stripped.startswith("^"):
                        continue
                    parts = stripped.split(None, 1)
                    if len(parts) == 2 and parts[1].strip() == ref_name and re.match(r"^[0-9a-fA-F]{40}$", parts[0]):
                        return parts[0].lower()
            except Exception:
                pass
    return ""


def get_running_commit(settings: Settings, repo_dir: Path = _BASE_DIR) -> str:
    """Return current running commit SHA from build metadata or local .git checkout."""
    if settings.build_commit and re.match(r"^[0-9a-fA-F]{7,40}$", settings.build_commit):
        return settings.build_commit.lower()
    direct_sha = _read_git_head_sha(repo_dir)
    if direct_sha:
        return direct_sha
    if (repo_dir / ".git").exists():
        git_bin = shutil.which("git") or "/usr/bin/git"
        try:
            proc = subprocess.run(
                [git_bin, "-c", f"safe.directory={repo_dir}", "-C", str(repo_dir), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0:
                sha = proc.stdout.strip().lower()
                if re.match(r"^[0-9a-f]{40}$", sha):
                    return sha
        except Exception:
            pass
    return ""


def read_updater_capabilities(settings: Settings) -> dict[str, Any]:
    """Read bare-metal updater capability metadata written by install-updater.sh."""
    cap_file = settings.data_dir / "updater-capabilities.json"
    if settings.deploy_mode == "docker":
        return {"updater_installed": False, "auto_lua_enabled": False}
    if not cap_file.is_file():
        return {"updater_installed": False, "auto_lua_enabled": False}
    try:
        data = json.loads(cap_file.read_text(encoding="utf-8"))
        return {
            "updater_installed": bool(data.get("updater_installed", False)),
            "auto_lua_enabled": bool(data.get("auto_lua_enabled", False)),
            "updated_at": str(data.get("updated_at", "")),
        }
    except Exception:
        return {"updater_installed": False, "auto_lua_enabled": False}


def read_update_execution_status(settings: Settings) -> dict[str, Any]:
    """Read latest bare-metal updater run progress/result from DATA_DIR/update-status.json."""
    pending = (settings.data_dir / "update-request.json").is_file()
    status_file = settings.data_dir / "update-status.json"
    if not status_file.is_file():
        return {"pending": pending, "state": "queued" if pending else "idle"}
    try:
        data = json.loads(status_file.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data["pending"] = pending
            return data
    except Exception:
        pass
    return {"pending": pending, "state": "queued" if pending else "idle"}


def queue_bare_metal_update(
    settings: Settings,
    *,
    channel: str,
    target_ref: str,
    actor_email: str,
    pre_update_backup: str,
) -> dict[str, Any]:
    """Write validated update request JSON for root systemd PathExists unit."""
    if settings.deploy_mode != "bare_metal":
        raise ValueError("Self-update execution is only supported on bare-metal deployments.")
    validated_ref = validate_git_ref(channel, target_ref)
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    req_path = settings.data_dir / "update-request.json"
    payload = {
        "channel": channel,
        "target_ref": validated_ref,
        "requested_by": actor_email,
        "requested_at": utc_now_iso(),
        "pre_update_backup": pre_update_backup,
    }
    fd, tmp_name = tempfile.mkstemp(prefix=".upd-req-", dir=str(settings.data_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, indent=2))
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, req_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return payload


class UpdaterStatusCache:
    """In-memory TTL cache for pinned GitHub release/commit checks."""

    def __init__(self, ttl_seconds: int = 600) -> None:
        self._ttl = ttl_seconds
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._client: Optional[httpx.AsyncClient] = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=httpx.Timeout(6.0, connect=3.0))
        return self._client

    async def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    def invalidate(self) -> None:
        self._cache.clear()

    async def check_updates(
        self,
        settings: Settings,
        *,
        channel: str,
        force: bool = False,
        repo_dir: Path = _BASE_DIR,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> dict[str, Any]:
        effective_channel = "stable" if settings.deploy_mode == "docker" else (channel if channel in {"stable", "alpha"} else "stable")
        running_commit, caps, exec_status = await asyncio.gather(
            asyncio.to_thread(get_running_commit, settings, repo_dir),
            asyncio.to_thread(read_updater_capabilities, settings),
            asyncio.to_thread(read_update_execution_status, settings),
        )

        now = time.monotonic()
        cached_entry = self._cache.get(effective_channel)
        if not force and cached_entry and (now - cached_entry[0]) < self._ttl:
            merged = dict(cached_entry[1])
            merged["execution"] = exec_status
            merged["capabilities"] = caps
            return merged

        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": f"OpenSigWeave/{APP_VERSION}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"

        client = http_client or self._get_client()

        result: dict[str, Any] = {
            "deploy_mode": settings.deploy_mode,
            "channel": effective_channel,
            "current_version": f"v{APP_VERSION}",
            "running_commit": running_commit,
            "latest_ref": "",
            "latest_label": "",
            "update_available": False,
            "release_notes": "",
            "release_url": "",
            "published_at": "",
            "lua_changed": False,
            "lua_diff_url": "",
            "checked_at": utc_now_iso(),
            "error": "",
            "capabilities": caps,
            "execution": exec_status,
            "webhook_configured": bool(settings.update_webhook_url),
        }

        try:
            if effective_channel == "stable":
                url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
                resp = await client.get(url, headers=headers)
                if resp.status_code != 200:
                    result["error"] = f"GitHub API returned HTTP {resp.status_code}."
                    return result
                payload = resp.json()
                tag_name = str(payload.get("tag_name") or "").strip()
                result["latest_ref"] = tag_name
                result["latest_label"] = tag_name
                result["release_notes"] = str(payload.get("body") or "")
                result["release_url"] = str(payload.get("html_url") or "")
                result["published_at"] = str(payload.get("published_at") or "")
                result["update_available"] = is_newer_semver(tag_name, APP_VERSION)
                base_ref = f"v{APP_VERSION}"
                head_ref = tag_name
            else:
                url = f"https://api.github.com/repos/{GITHUB_REPO}/commits/main"
                resp = await client.get(url, headers=headers)
                if resp.status_code != 200:
                    result["error"] = f"GitHub API returned HTTP {resp.status_code}."
                    return result
                payload = resp.json()
                sha = str(payload.get("sha") or "").strip().lower()
                commit_info = payload.get("commit") if isinstance(payload.get("commit"), dict) else {}
                author_info = commit_info.get("author") if isinstance(commit_info.get("author"), dict) else {}
                result["latest_ref"] = sha
                result["latest_label"] = sha[:7] if sha else ""
                result["release_notes"] = str(commit_info.get("message") or "")
                result["release_url"] = str(payload.get("html_url") or "")
                result["published_at"] = str(author_info.get("date") or "")
                result["update_available"] = bool(sha and (not running_commit or sha != running_commit))
                base_ref = running_commit
                head_ref = sha

            if result["update_available"] and base_ref and head_ref and base_ref != head_ref:
                cmp_url = f"https://api.github.com/repos/{GITHUB_REPO}/compare/{base_ref}...{head_ref}"
                cmp_resp = await client.get(cmp_url, headers=headers)
                if cmp_resp.status_code == 200:
                    cmp_data = cmp_resp.json()
                    files = cmp_data.get("files") if isinstance(cmp_data.get("files"), list) else []
                    result["lua_changed"] = any(
                        isinstance(f, dict) and f.get("filename") == "rspamd/opensigweave.lua"
                        for f in files
                    )
                    if result["lua_changed"]:
                        result["lua_diff_url"] = str(cmp_data.get("html_url") or result["release_url"])

            self._cache[effective_channel] = (now, dict(result))
            return result
        except Exception as exc:
            result["error"] = f"Failed to reach GitHub API: {exc.__class__.__name__}"
            return result


async def trigger_docker_update_webhook(
    settings: Settings,
    *,
    target_ref: str,
    http_client: Optional[httpx.AsyncClient] = None,
) -> dict[str, Any]:
    """Call operator-configured UPDATE_WEBHOOK_URL without exposing Docker socket."""
    if not settings.update_webhook_url:
        raise ValueError("UPDATE_WEBHOOK_URL is not configured.")
    headers = {"Content-Type": "application/json"}
    if settings.update_webhook_token:
        headers["Authorization"] = f"Bearer {settings.update_webhook_token}"
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=4.0))
    try:
        resp = await client.post(
            settings.update_webhook_url,
            headers=headers,
            json={"repository": GITHUB_REPO, "target_ref": target_ref, "source": "opensigweave"},
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"Update webhook returned HTTP {resp.status_code}.")
        return {"status": "triggered", "http_status": resp.status_code}
    finally:
        if owns_client:
            await client.aclose()
