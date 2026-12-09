"""Idempotent, versioned SQLite schema migrations for OpenSigWeave."""

from __future__ import annotations

import logging
from typing import Callable

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine

from database import Base, utc_now_iso

logger = logging.getLogger("opensigweave.migrations")

CURRENT_SCHEMA_VERSION = 7


def _get_table_columns(conn: Connection, table_name: str) -> set[str]:
    rows = conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
    return {str(row[1]) for row in rows}


def _migration_1_ensure_v2_columns(conn: Connection) -> None:
    """Backfill v2.0 columns when upgrading from v1.x databases."""
    cols = _get_table_columns(conn, "domains")
    if "trim_whitespace" not in cols:
        conn.execute(text("ALTER TABLE domains ADD COLUMN trim_whitespace BOOLEAN NOT NULL DEFAULT 1"))
    if "strip_device_signatures" not in cols:
        conn.execute(text("ALTER TABLE domains ADD COLUMN strip_device_signatures BOOLEAN NOT NULL DEFAULT 0"))


def _migration_2_add_footer_custom_attrs_admin_override(conn: Connection) -> None:
    """Add v2.1 columns for domain footers, custom attributes, and admin-enforced overrides."""
    domain_cols = _get_table_columns(conn, "domains")
    if "footer_enabled" not in domain_cols:
        conn.execute(text("ALTER TABLE domains ADD COLUMN footer_enabled BOOLEAN NOT NULL DEFAULT 0"))
    if "footer_html" not in domain_cols:
        conn.execute(text("ALTER TABLE domains ADD COLUMN footer_html TEXT NOT NULL DEFAULT ''"))
    if "custom_attributes_json" not in domain_cols:
        conn.execute(text("ALTER TABLE domains ADD COLUMN custom_attributes_json TEXT NOT NULL DEFAULT '[]'"))

    override_cols = _get_table_columns(conn, "user_overrides")
    if "set_by_admin" not in override_cols:
        conn.execute(text("ALTER TABLE user_overrides ADD COLUMN set_by_admin BOOLEAN NOT NULL DEFAULT 0"))


def _normalize_column_lowercase(
    conn: Connection,
    *,
    table: str,
    column: str,
    prefer_truthy_col: str | None = None,
) -> None:
    """Normalize unique string columns to trimmed lowercase without colliding on case duplicates."""
    select_cols = f"id, {column}" + (f", {prefer_truthy_col}" if prefer_truthy_col else "")
    rows = conn.execute(text(f"SELECT {select_cols} FROM {table} ORDER BY id ASC")).fetchall()

    grouped: dict[str, list[tuple[int, str, bool]]] = {}
    for row in rows:
        row_id = int(row[0])
        raw_val = str(row[1] or "")
        norm_val = raw_val.strip().lower()
        if not norm_val:
            continue
        is_preferred = bool(row[2]) if prefer_truthy_col else False
        grouped.setdefault(norm_val, []).append((row_id, raw_val, is_preferred))

    for norm_val, group_rows in grouped.items():
        exact_rows = [r for r in group_rows if r[1] == norm_val]
        if exact_rows:
            winner_id, _winner_raw, winner_pref = exact_rows[0]
            if prefer_truthy_col and not winner_pref and any(r[2] for r in group_rows):
                conn.execute(
                    text(f"UPDATE {table} SET {prefer_truthy_col} = 1 WHERE id = :id"),
                    {"id": winner_id},
                )
            for row_id, raw_val, _pref in group_rows:
                if row_id != winner_id:
                    logger.warning(
                        "Skipping lowercase normalization for colliding %s.%s row id=%s (%r); exact row id=%s already exists.",
                        table,
                        column,
                        row_id,
                        raw_val,
                        winner_id,
                    )
            continue

        if prefer_truthy_col:
            preferred = [r for r in group_rows if r[2]]
            winner_id, winner_raw, _ = preferred[0] if preferred else group_rows[0]
        else:
            winner_id, winner_raw, _ = group_rows[0]

        conn.execute(
            text(f"UPDATE {table} SET {column} = :norm WHERE id = :id"),
            {"norm": norm_val, "id": winner_id},
        )
        for row_id, raw_val, _pref in group_rows:
            if row_id != winner_id:
                logger.warning(
                    "Skipping lowercase normalization for colliding %s.%s row id=%s (%r); kept normalized id=%s (%r).",
                    table,
                    column,
                    row_id,
                    raw_val,
                    winner_id,
                    winner_raw,
                )


def _migration_3_normalize_lowercase(conn: Connection) -> None:
    """Normalize stored domain names and user emails to lowercase."""
    _normalize_column_lowercase(conn, table="domains", column="domain_name")
    _normalize_column_lowercase(conn, table="user_overrides", column="user_email", prefer_truthy_col="is_disabled")


def _migration_4_v3_1_schema(conn: Connection) -> None:
    """Add v3.1 columns for domain-scoped audit logs and scoped non-destructive image assets."""
    audit_cols = _get_table_columns(conn, "audit_logs")
    if audit_cols and "domain_name" not in audit_cols:
        conn.execute(text("ALTER TABLE audit_logs ADD COLUMN domain_name TEXT NOT NULL DEFAULT ''"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_logs_domain_name ON audit_logs (domain_name)"))

    asset_cols = _get_table_columns(conn, "assets")
    if asset_cols:
        alter_statements: list[tuple[str, str]] = [
            ("original_filename", "TEXT NOT NULL DEFAULT ''"),
            ("original_size_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("scope", "TEXT NOT NULL DEFAULT 'global'"),
            ("owner_email", "TEXT NOT NULL DEFAULT ''"),
            ("domain_id", "INTEGER NULL REFERENCES domains(id) ON DELETE CASCADE"),
            ("all_domains", "BOOLEAN NOT NULL DEFAULT 1"),
            ("visible_to_users", "BOOLEAN NOT NULL DEFAULT 1"),
            ("domain_admin_can_edit", "BOOLEAN NOT NULL DEFAULT 0"),
            ("counts_toward_quota", "BOOLEAN NOT NULL DEFAULT 0"),
            ("width", "INTEGER NOT NULL DEFAULT 0"),
            ("height", "INTEGER NOT NULL DEFAULT 0"),
            ("orig_width", "INTEGER NOT NULL DEFAULT 0"),
            ("orig_height", "INTEGER NOT NULL DEFAULT 0"),
            ("is_animated", "BOOLEAN NOT NULL DEFAULT 0"),
            ("edit_params_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("edit_version", "INTEGER NOT NULL DEFAULT 1"),
            ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ]
        for col_name, col_def in alter_statements:
            if col_name not in asset_cols:
                conn.execute(text(f"ALTER TABLE assets ADD COLUMN {col_name} {col_def}"))

        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_assets_scope ON assets (scope)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_assets_owner_email ON assets (owner_email)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_assets_domain_id ON assets (domain_id)"))

        conn.execute(
            text(
                """
                UPDATE assets
                SET scope = 'global',
                    all_domains = 1,
                    visible_to_users = 1,
                    domain_admin_can_edit = 0,
                    counts_toward_quota = 0,
                    edit_version = CASE WHEN edit_version IS NULL OR edit_version < 1 THEN 1 ELSE edit_version END
                WHERE scope = '' OR scope IS NULL
                """
            )
        )
        conn.execute(text("UPDATE assets SET original_size_bytes = size_bytes WHERE original_size_bytes = 0"))
        conn.execute(text("UPDATE assets SET updated_at = created_at WHERE updated_at = '' OR updated_at IS NULL"))


def _migration_5_add_local_profiles(conn: Connection) -> None:
    """Create local_profiles fallback table and index if absent."""
    conn.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS local_profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                first_name TEXT NOT NULL DEFAULT '',
                last_name TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL DEFAULT '',
                phone TEXT NOT NULL DEFAULT '',
                custom_attributes_json TEXT NOT NULL DEFAULT '{}',
                updated_by TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
            )
            """
        )
    )
    conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_local_profiles_email ON local_profiles (email)"))


def _migration_6_add_embed_inline_images(conn: Connection) -> None:
    """Add per-domain inline CID image embedding toggle column."""
    cols = _get_table_columns(conn, "domains")
    if "embed_inline_images" not in cols:
        conn.execute(text("ALTER TABLE domains ADD COLUMN embed_inline_images BOOLEAN NOT NULL DEFAULT 0"))


def _migration_7_add_override_domain_and_indexes(conn: Connection) -> None:
    """Add indexed user_overrides.domain_name and composite audit_logs index."""
    override_cols = _get_table_columns(conn, "user_overrides")
    if "domain_name" not in override_cols:
        conn.execute(text("ALTER TABLE user_overrides ADD COLUMN domain_name TEXT NOT NULL DEFAULT ''"))
    conn.execute(
        text(
            """
            UPDATE user_overrides
            SET domain_name = lower(substr(user_email, instr(user_email, '@') + 1))
            WHERE instr(user_email, '@') > 0 AND (domain_name = '' OR domain_name IS NULL)
            """
        )
    )
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_user_overrides_domain_name ON user_overrides (domain_name)"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_logs_domain_id ON audit_logs (domain_name, id DESC)"))


MIGRATIONS: list[tuple[int, str, Callable[[Connection], None]]] = [
    (1, "ensure_v2_columns", _migration_1_ensure_v2_columns),
    (2, "add_footer_custom_attrs_admin_override", _migration_2_add_footer_custom_attrs_admin_override),
    (3, "normalize_lowercase_domains_and_emails", _migration_3_normalize_lowercase),
    (4, "add_rbac_scoped_assets_settings_and_audit_domain", _migration_4_v3_1_schema),
    (5, "add_local_profiles", _migration_5_add_local_profiles),
    (6, "add_embed_inline_images", _migration_6_add_embed_inline_images),
    (7, "add_override_domain_and_indexes", _migration_7_add_override_domain_and_indexes),
]


def run_migrations(engine: Engine) -> None:
    """Create missing tables and apply any unapplied schema migrations."""
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )
                """
            )
        )

    Base.metadata.create_all(bind=engine)

    with engine.begin() as conn:
        applied_rows = conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
        applied = {int(row[0]) for row in applied_rows}

    for version, name, migration_fn in MIGRATIONS:
        if version in applied:
            continue
        logger.info("Applying schema migration v%s: %s", version, name)
        with engine.begin() as conn:
            migration_fn(conn)
            conn.execute(
                text("INSERT INTO schema_migrations (version, name, applied_at) VALUES (:v, :n, :ts)"),
                {"v": version, "n": name, "ts": utc_now_iso()},
            )
