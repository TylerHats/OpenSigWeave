"""Idempotent, versioned SQLite schema migrations for OpenSigWeave."""

from __future__ import annotations

import logging
from typing import Callable

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine

from database import Base, utc_now_iso

logger = logging.getLogger("opensigweave.migrations")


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

    seen_targets: dict[str, int] = {}
    for row in rows:
        row_id = int(row[0])
        raw_val = str(row[1] or "")
        norm_val = raw_val.strip().lower()
        if not norm_val:
            continue

        # Reserve rows already exact lowercase first or higher priority duplicates.
        is_exact = raw_val == norm_val
        is_preferred = bool(row[2]) if prefer_truthy_col else False
        if norm_val not in seen_targets:
            seen_targets[norm_val] = row_id
        elif is_exact or is_preferred:
            existing_id = seen_targets[norm_val]
            # Keep existing if it was already exact & preferred, otherwise log collision and skip.
            logger.warning(
                "Duplicate case-insensitive value in %s.%s for %r (ids %s and %s); keeping id %s.",
                table,
                column,
                norm_val,
                existing_id,
                row_id,
                existing_id,
            )

    for row in rows:
        row_id = int(row[0])
        raw_val = str(row[1] or "")
        norm_val = raw_val.strip().lower()
        if not norm_val or raw_val == norm_val:
            continue
        if seen_targets.get(norm_val) == row_id:
            conn.execute(
                text(f"UPDATE {table} SET {column} = :norm WHERE id = :id"),
                {"norm": norm_val, "id": row_id},
            )
        else:
            logger.warning(
                "Skipping lowercase normalization for colliding %s row id=%s (%r).",
                table,
                row_id,
                raw_val,
            )


def _migration_3_normalize_lowercase(conn: Connection) -> None:
    """Normalize stored domain names and user emails to lowercase."""
    _normalize_column_lowercase(conn, table="domains", column="domain_name")
    _normalize_column_lowercase(conn, table="user_overrides", column="user_email", prefer_truthy_col="is_disabled")


MIGRATIONS: list[tuple[int, str, Callable[[Connection], None]]] = [
    (1, "ensure_v2_columns", _migration_1_ensure_v2_columns),
    (2, "add_footer_custom_attrs_admin_override", _migration_2_add_footer_custom_attrs_admin_override),
    (3, "normalize_lowercase_domains_and_emails", _migration_3_normalize_lowercase),
]


def run_migrations(engine: Engine) -> None:
    """Create missing tables and apply any unapplied schema migrations."""
    # Ensure schema_migrations exists before running versioned steps.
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

    # Create base tables if fresh database (does not alter pre-existing tables).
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
