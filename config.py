"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union

from dotenv import load_dotenv

load_dotenv()

APP_VERSION = "3.3.1"
GITHUB_REPO = "TylerHats/OpenSigWeave"
MIN_SECRET_KEY_LENGTH = 32
_BASE_DIR = Path(__file__).resolve().parent


def _parse_bool(value: Optional[str], default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() not in {"0", "false", "no", "off"}


def _parse_int(value: Optional[str], default: int, minimum: int = 0) -> int:
    if value is None or value.strip() == "":
        return default
    try:
        parsed = int(value.strip())
    except ValueError:
        return default
    return max(parsed, minimum)


def _detect_deploy_mode() -> str:
    explicit = os.environ.get("OSW_DEPLOY_MODE", "").strip().lower()
    if explicit in {"docker", "bare_metal"}:
        return explicit
    if Path("/.dockerenv").exists():
        return "docker"
    return "bare_metal"


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for OpenSigWeave."""

    secret_key: str
    authentik_url: str
    authentik_slug: str
    client_id: str
    client_secret: str
    authentik_api_token: str
    authentik_ca_bundle: Optional[str]
    authentik_tls_verify_flag: bool
    authentik_cache_ttl: int
    engine_api_key: str
    app_base_url: str
    data_dir: Path
    database_url: str
    assets_dir: Path
    branding_dir: Path
    backups_dir: Optional[Path] = None
    env_file_path: Optional[Path] = None
    session_https_only: bool = True
    session_max_age: int = 8 * 3600
    admin_group: str = "signature-admins"
    user_group: str = "signature-users"
    deploy_mode: str = "bare_metal"
    build_commit: str = ""
    github_token: str = ""
    update_webhook_url: str = ""
    update_webhook_token: str = ""
    authentik_webhook_secret: str = ""
    session_role_revalidate_seconds: int = 60
    session_role_grace_seconds: int = 300
    max_html_bytes: int = 100_000
    max_asset_bytes: int = 10 * 1024 * 1024
    max_backup_upload_bytes: int = 250 * 1024 * 1024
    max_backup_uncompressed_bytes: int = 512 * 1024 * 1024

    def __post_init__(self) -> None:
        if self.backups_dir is None:
            object.__setattr__(self, "backups_dir", self.data_dir / "backups")
        if self.env_file_path is None:
            object.__setattr__(self, "env_file_path", _BASE_DIR / ".env")

    @property
    def authentik_tls_verify(self) -> Union[bool, str]:
        """Return CA bundle path or boolean TLS verification flag."""
        if self.authentik_ca_bundle:
            return self.authentik_ca_bundle
        return self.authentik_tls_verify_flag

    def build_authentik_httpx_verify(self) -> Union[bool, str, ssl.SSLContext]:
        """Build httpx/Authlib-compatible TLS verify target supporting CA file/directory."""
        if self.authentik_ca_bundle:
            ca_path = Path(self.authentik_ca_bundle)
            if ca_path.is_file():
                return ssl.create_default_context(cafile=str(ca_path))
            if ca_path.is_dir():
                return ssl.create_default_context(capath=str(ca_path))
            return self.authentik_ca_bundle
        return self.authentik_tls_verify_flag

    @property
    def oidc_configured(self) -> bool:
        return bool(self.authentik_url and self.authentik_slug and self.client_id and self.client_secret)

    @property
    def authentik_api_configured(self) -> bool:
        return bool(self.authentik_url and self.authentik_api_token)


def get_settings(*, validate_secret: bool = True) -> Settings:
    """Read settings from environment variables and enforce secret requirements."""
    secret_key = os.environ.get("SECRET_KEY", "")
    if validate_secret and len(secret_key) < MIN_SECRET_KEY_LENGTH:
        raise RuntimeError(
            f"SECRET_KEY environment variable must be set and at least {MIN_SECRET_KEY_LENGTH} characters long."
        )

    data_dir = Path(os.environ.get("DATA_DIR", ".")).resolve()
    database_url = os.environ.get("DATABASE_URL", "").strip()
    if not database_url:
        database_url = f"sqlite:///{(data_dir / 'opensigweave.db').as_posix()}"

    ca_bundle = os.environ.get("AUTHENTIK_CA_BUNDLE", "").strip() or None
    raw_env_path = os.environ.get("ENV_FILE_PATH", "").strip()
    env_file_path = Path(raw_env_path).resolve() if raw_env_path else (_BASE_DIR / ".env")

    build_commit = os.environ.get("OSW_BUILD_COMMIT", "").strip()
    if build_commit.lower() == "unknown":
        build_commit = ""

    return Settings(
        secret_key=secret_key,
        authentik_url=os.environ.get("AUTHENTIK_URL", "").strip().rstrip("/"),
        authentik_slug=os.environ.get("AUTHENTIK_SLUG", "").strip(),
        client_id=os.environ.get("CLIENT_ID", "").strip(),
        client_secret=os.environ.get("CLIENT_SECRET", "").strip(),
        authentik_api_token=os.environ.get("AUTHENTIK_API_TOKEN", "").strip(),
        authentik_ca_bundle=ca_bundle,
        authentik_tls_verify_flag=_parse_bool(os.environ.get("AUTHENTIK_TLS_VERIFY"), True),
        authentik_cache_ttl=_parse_int(os.environ.get("AUTHENTIK_CACHE_TTL"), 300, minimum=0),
        engine_api_key=os.environ.get("ENGINE_API_KEY", "").strip(),
        app_base_url=os.environ.get("APP_BASE_URL", "").strip().rstrip("/"),
        data_dir=data_dir,
        database_url=database_url,
        assets_dir=data_dir / "assets",
        backups_dir=data_dir / "backups",
        branding_dir=Path(os.environ.get("BRANDING_DIR", "branding")).resolve(),
        env_file_path=env_file_path,
        session_https_only=_parse_bool(os.environ.get("SESSION_HTTPS_ONLY"), True),
        session_max_age=_parse_int(os.environ.get("SESSION_MAX_AGE"), 8 * 3600, minimum=60),
        admin_group=os.environ.get("ADMIN_GROUP", "signature-admins").strip() or "signature-admins",
        user_group=os.environ.get("USER_GROUP", "signature-users").strip() or "signature-users",
        deploy_mode=_detect_deploy_mode(),
        build_commit=build_commit,
        github_token=os.environ.get("GITHUB_TOKEN", "").strip(),
        update_webhook_url=os.environ.get("UPDATE_WEBHOOK_URL", "").strip(),
        update_webhook_token=os.environ.get("UPDATE_WEBHOOK_TOKEN", "").strip(),
        authentik_webhook_secret=os.environ.get("AUTHENTIK_WEBHOOK_SECRET", "").strip(),
        session_role_revalidate_seconds=_parse_int(os.environ.get("SESSION_ROLE_REVALIDATE_SECONDS"), 60, minimum=0),
        session_role_grace_seconds=_parse_int(os.environ.get("SESSION_ROLE_GRACE_SECONDS"), 300, minimum=0),
    )
