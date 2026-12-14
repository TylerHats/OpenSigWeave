"""Comprehensive security, RBAC, asset editor, backup, update, migration, and UI test suite."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import tarfile
import time
import base64
from base64 import b64encode
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import certifi
import httpx
import pytest
from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from PIL import Image
from sqlalchemy import event

TEST_SECRET_KEY = "test-secret-key-at-least-32-characters-long-1234"
TEST_ENGINE_KEY = "test-engine-api-key-super-secret-value"

# Ensure module-level import of main.py succeeds under pytest.
os.environ.setdefault("SECRET_KEY", TEST_SECRET_KEY)
os.environ.setdefault("ENGINE_API_KEY", TEST_ENGINE_KEY)

from authentik import AuthentikClient
from backups import is_scheduled_backup_due, prune_scheduled_backups, run_scheduled_backup_tick
from config import APP_VERSION, Settings, get_settings
from database import DomainDB, UserOverrideDB, create_db_engine
from main import create_app
from migrations import CURRENT_SCHEMA_VERSION, run_migrations
from security import decrypt_app_secret, sanitize_signature_html
from templating import html_to_plain_text, render_template


def make_session_cookie(payload: dict[str, Any], secret_key: str = TEST_SECRET_KEY) -> str:
    raw = b64encode(json.dumps(payload).encode("utf-8"))
    return TimestampSigner(secret_key).sign(raw).decode("utf-8")


def make_test_png(width: int = 40, height: int = 20, color: tuple[int, int, int] = (30, 120, 220)) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (width, height), color)
    img.save(buf, format="PNG")
    return buf.getvalue()


def make_test_jpeg_with_exif(width: int = 200, height: int = 100) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (width, height), (200, 60, 80))
    exif = Image.Exif()
    exif[0x010F] = "SecretCameraVendor"
    img.save(buf, format="JPEG", exif=exif)
    return buf.getvalue()


def build_test_settings(tmp_path: Path, **overrides: Any) -> Settings:
    data_dir = tmp_path / "data"
    branding_dir = tmp_path / "branding"
    branding_dir.mkdir(parents=True, exist_ok=True)
    defaults: dict[str, Any] = {
        "secret_key": TEST_SECRET_KEY,
        "authentik_url": "https://auth.example.test",
        "authentik_slug": "opensigweave",
        "client_id": "test-client",
        "client_secret": "test-client-secret",
        "authentik_api_token": "test-ak-token",
        "authentik_ca_bundle": None,
        "authentik_tls_verify_flag": True,
        "authentik_cache_ttl": 300,
        "engine_api_key": TEST_ENGINE_KEY,
        "app_base_url": "http://testserver",
        "data_dir": data_dir,
        "database_url": f"sqlite:///{(data_dir / 'opensigweave.db').as_posix()}",
        "assets_dir": data_dir / "assets",
        "backups_dir": data_dir / "backups",
        "branding_dir": branding_dir,
        "env_file_path": tmp_path / ".env",
        "session_https_only": False,
        "session_max_age": 3600,
        "admin_group": "signature-admins",
        "user_group": "signature-users",
        "deploy_mode": "bare_metal",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def set_auth_session(
    client: TestClient,
    *,
    email: str,
    is_admin: bool = False,
    is_user: bool = True,
    name: str = "Test User",
    csrf_token: str = "csrf-test-token-123",
    attributes: dict[str, Any] | None = None,
    roles_verified_at: int | float | None = None,
) -> str:
    session_data = {
        "user": {
            "sub": f"sub-{email}",
            "email": email,
            "name": name,
            "given_name": name.split()[0] if name else "Test",
            "family_name": " ".join(name.split()[1:]) if len(name.split()) > 1 else "",
            "is_admin": is_admin,
            "is_user": is_user,
            "roles_verified_at": time.time() if roles_verified_at is None else roles_verified_at,
            "attributes": attributes if attributes is not None else {"title": "Engineer", "phone": "555-0100"},
        },
        "csrf_token": csrf_token,
    }
    cookie_val = make_session_cookie(session_data)
    client.cookies.clear()
    client.cookies.set("session", cookie_val)
    return csrf_token


@pytest.fixture()
def app_client(tmp_path: Path):
    settings = build_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        yield app, client, settings


def test_secret_key_validation_fails_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        get_settings(validate_secret=True)

    monkeypatch.setenv("SECRET_KEY", "too-short-secret")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        get_settings(validate_secret=True)


def test_default_settings_hardening(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.delenv("SESSION_HTTPS_ONLY", raising=False)
    monkeypatch.delenv("AUTHENTIK_TLS_VERIFY", raising=False)
    s = get_settings(validate_secret=True)
    assert s.session_https_only is True
    assert s.authentik_tls_verify is True


def test_domains_routes_require_auth_and_admin(app_client) -> None:
    _app, client, _settings = app_client

    assert client.get("/domains/").status_code == 401
    assert client.post("/domains/", json={"domain_name": "example.com"}).status_code == 401
    assert client.put(
        "/domains/1",
        json={
            "is_active": True,
            "allow_overrides": True,
            "inject_on_replies": False,
            "trim_whitespace": True,
            "strip_device_signatures": False,
            "template_html": "<p>hi</p>",
        },
    ).status_code == 401
    assert client.delete("/domains/1").status_code == 401

    csrf = set_auth_session(client, email="alice@example.com", is_admin=False, is_user=True)
    assert client.get("/domains/").status_code == 403
    assert client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "example.com"}).status_code == 403
    assert client.delete("/domains/1", headers={"X-CSRF-Token": csrf}).status_code == 403
    assert client.get("/api/admin/audit-logs").status_code == 403


def test_user_with_no_groups_blocked_from_portal_and_api(app_client) -> None:
    _app, client, _settings = app_client
    csrf = set_auth_session(client, email="outsider@example.com", is_admin=False, is_user=False)
    assert client.get("/").status_code == 403
    assert client.get("/api/my-signature").status_code == 403
    assert client.post("/api/my-signature", headers={"X-CSRF-Token": csrf}, json={"html_content": "<p>hi</p>"}).status_code == 403
    assert client.delete("/api/my-signature", headers={"X-CSRF-Token": csrf}).status_code == 403


def test_csrf_and_origin_enforcement_and_logout(app_client) -> None:
    _app, client, _settings = app_client
    csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)

    assert client.post("/domains/", json={"domain_name": "example.com"}).status_code == 403
    assert client.post("/domains/", headers={"X-CSRF-Token": "wrong"}, json={"domain_name": "example.com"}).status_code == 403
    assert client.post(
        "/domains/",
        headers={"X-CSRF-Token": csrf, "Origin": "https://evil.attacker"},
        json={"domain_name": "example.com"},
    ).status_code == 403

    resp = client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "Example.COM"})
    assert resp.status_code == 201
    assert resp.json()["domain_name"] == "example.com"

    assert client.post("/logout", follow_redirects=False).status_code == 403
    logout_resp = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert logout_resp.status_code == 303
    assert "end-session" in logout_resp.headers["location"]
    assert "post_logout_redirect_uri=" in logout_resp.headers["location"]


def test_kill_switch_and_allow_overrides_enforcement(app_client) -> None:
    app, client, _settings = app_client
    admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
    dom = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "example.com"}).json()

    put_resp = client.put(
        f"/domains/{dom['id']}",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "is_active": True,
            "allow_overrides": True,
            "inject_on_replies": False,
            "trim_whitespace": True,
            "strip_device_signatures": False,
            "template_html": "<p>Master {{ first_name }}</p>",
            "footer_enabled": True,
            "footer_html": "<p>Legal Disclaimer</p>",
            "custom_attributes": [],
        },
    )
    assert put_resp.status_code == 200

    ov_resp = client.post(
        "/api/admin/overrides",
        headers={"X-CSRF-Token": admin_csrf},
        json={"user_email": "noreply@example.com", "html_content": "", "is_disabled": True, "set_by_admin": True},
    )
    assert ov_resp.status_code == 200

    user_csrf = set_auth_session(client, email="noreply@example.com", is_admin=False, is_user=True)
    assert client.delete("/api/my-signature", headers={"X-CSRF-Token": user_csrf}).status_code == 403
    assert client.post("/api/my-signature", headers={"X-CSRF-Token": user_csrf}, json={"html_content": "<p>hack</p>"}).status_code == 403

    sig_resp = client.get("/api/signature/noreply@example.com", headers={"X-Engine-Key": TEST_ENGINE_KEY})
    assert sig_resp.status_code == 200
    assert sig_resp.json()["html"] == ""

    alice_csrf = set_auth_session(client, email="alice@example.com", is_admin=False, is_user=True)
    assert client.post(
        "/api/my-signature",
        headers={"X-CSRF-Token": alice_csrf},
        json={"html_content": "<p>Alice Custom</p>"},
    ).status_code == 200

    admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
    assert client.post(
        "/api/admin/overrides",
        headers={"X-CSRF-Token": admin_csrf},
        json={"user_email": "bob@example.com", "html_content": "<p>Bob Admin Override</p>", "is_disabled": False, "set_by_admin": True},
    ).status_code == 200

    assert client.put(
        f"/domains/{dom['id']}",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "is_active": True,
            "allow_overrides": False,
            "inject_on_replies": False,
            "trim_whitespace": True,
            "strip_device_signatures": False,
            "template_html": "<p>Master {{ first_name }}</p>",
            "footer_enabled": True,
            "footer_html": "<p>Legal Disclaimer</p>",
            "custom_attributes": [],
        },
    ).status_code == 200

    alice_csrf = set_auth_session(client, email="alice@example.com", is_admin=False, is_user=True)
    assert client.post("/api/my-signature", headers={"X-CSRF-Token": alice_csrf}, json={"html_content": "<p>New</p>"}).status_code == 403
    assert client.delete("/api/my-signature", headers={"X-CSRF-Token": alice_csrf}).status_code == 403

    app.state.authentik_client._settings = build_test_settings(Path("/tmp"), authentik_api_token="")
    alice_sig = client.get("/api/signature/alice@example.com", headers={"X-Engine-Key": TEST_ENGINE_KEY}).json()
    assert "Master Alice" in alice_sig["html"]
    assert "Alice Custom" not in alice_sig["html"]
    assert "Legal Disclaimer" in alice_sig["html"]

    bob_sig = client.get("/api/signature/bob@example.com", headers={"X-Engine-Key": TEST_ENGINE_KEY}).json()
    assert "Bob Admin Override" in bob_sig["html"]
    assert "Legal Disclaimer" in bob_sig["html"]


def test_html_sanitization_and_conditional_table_preservation() -> None:
    dirty = (
        '<html><head><title>Title</title><style>body{display:none}</style></head>'
        '<body>'
        '<script>alert(1)</script>'
        '<svg onload="alert(2)"><circle/></svg>'
        '<img src="https://example.com/logo.png" onerror="alert(3)" style="color: red; background: url(javascript:alert(4)); position: fixed">'
        '<a href="javascript:alert(5)">Bad</a>'
        '<a href="mailto:{{ email }}">Mail Me</a>'
        '<table><tbody>{{#if phone}}<tr><td>{{ phone }}</td></tr>{{/if}}</tbody></table>'
        '</body></html>'
    )
    cleaned = sanitize_signature_html(dirty)
    assert "<script" not in cleaned
    assert "<svg" not in cleaned
    assert "<style" not in cleaned
    assert "<title" not in cleaned
    assert "onerror" not in cleaned
    assert "javascript:" not in cleaned
    assert "position" not in cleaned
    assert 'src="https://example.com/logo.png"' in cleaned
    assert 'href="mailto:{{ email }}"' in cleaned
    assert "<table><tbody>{{#if phone}}<tr><td>{{ phone }}</td></tr>{{/if}}</tbody></table>" in cleaned


def test_template_conditionals_escaping_and_backslash_safety() -> None:
    tpl = (
        "<p><strong>{{ first_name }}</strong></p>"
        "<table><tbody>"
        "{{#if phone}}<tr><td>Phone: {{ phone }}</td></tr>{{else}}<tr><td>No Phone</td></tr>{{/if}}"
        "{{#unless dept}}<tr><td>General</td></tr>{{/unless}}"
        "{{#if title}}{{#if dept}}<tr><td>{{ title }} / {{ dept }}</td></tr>{{/if}}{{/if}}"
        "</tbody></table>"
    )
    variables = {
        "first_name": "Bob <script>alert(1)</script>",
        "phone": "555-1234",
        "title": r"R&D \ Ops",
        "dept": "Infra & Cloud",
    }
    rendered = render_template(tpl, variables)
    assert "Bob &lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "<script>" not in rendered
    assert "Phone: 555-1234" in rendered
    assert "No Phone" not in rendered
    assert "General" not in rendered
    assert r"R&amp;D \ Ops / Infra &amp; Cloud" in rendered

    rendered_empty = render_template(tpl, {"first_name": "Jane", "phone": "", "title": "Lead", "dept": ""})
    assert "No Phone" in rendered_empty
    assert "General" in rendered_empty
    assert "Phone:" not in rendered_empty

    plain = html_to_plain_text("<p>Hello <strong>World</strong></p><p>Line 2 &amp; More</p>")
    assert plain == "Hello World\n\nLine 2 & More"


@pytest.mark.asyncio
async def test_authentik_exact_match_caching_and_stale_fallback(tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []
    mode = {"fail": False}

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append({"url": str(request.url), "params": dict(request.url.params)})
        if mode["fail"]:
            return httpx.Response(500, text="server error")
        return httpx.Response(
            200,
            json={
                "results": [
                    {"email": "sales-bob@example.com", "name": "Sales Bob", "attributes": {"title": "Wrong", "phone": "000"}},
                    {"email": "bob@example.com", "name": "Bob Smith", "attributes": {"title": ["Principal"], "phone": "555-9999", "profile": {"dept": "Security"}}},
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        settings = build_test_settings(tmp_path, authentik_cache_ttl=60)
        ak = AuthentikClient(settings, client=http_client)

        res1 = await ak.fetch_user("Bob@Example.COM")
        assert res1.status == "live"
        assert res1.user_data is not None
        assert res1.user_data["email"] == "bob@example.com"
        assert res1.user_data["name"] == "Bob Smith"
        assert len(calls) == 1
        assert calls[0]["params"] == {"email": "bob@example.com"}

        res2 = await ak.fetch_user("bob@example.com")
        assert res2.status == "cache_hit"
        assert len(calls) == 1

        ak.invalidate("bob@example.com")
        mode["fail"] = True
        res3 = await ak.fetch_user("bob@example.com")
        assert res3.status == "stale_fallback"
        assert res3.user_data["name"] == "Bob Smith"


def test_reply_short_circuit_and_footer_only_and_custom_attrs(tmp_path: Path) -> None:
    ak_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal ak_calls
        ak_calls += 1
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "email": "alice@example.com",
                        "name": "Alice Doe",
                        "attributes": {"title": "SRE", "phone": "", "department": "Platform"},
                    }
                ]
            },
        )

    settings = build_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

        admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
        dom = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "example.com"}).json()

        assert client.put(
            f"/domains/{dom['id']}",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "is_active": True,
                "allow_overrides": True,
                "inject_on_replies": False,
                "trim_whitespace": True,
                "strip_device_signatures": False,
                "template_html": "",
                "footer_enabled": True,
                "footer_html": "<p>Dept: {{ department }} | {{ first_name }}</p>",
                "custom_attributes": [{"key": "department", "authentik_attr": "department", "label": "Department"}],
            },
        ).status_code == 200

        assert client.get("/api/signature/alice@example.com", headers={"X-Engine-Key": "wrong"}).status_code == 401

        reply_resp = client.get(
            "/api/signature/alice@example.com?is_reply=true",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert reply_resp.status_code == 200
        assert reply_resp.json()["html"] == ""
        assert ak_calls == 0

        new_resp = client.get(
            "/api/signature/alice@example.com?is_reply=false",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert new_resp.status_code == 200
        body = new_resp.json()
        assert "Dept: Platform | Alice" in body["html"]
        assert "Dept: Platform | Alice" in body["text"]
        assert ak_calls == 1

        dry_resp = client.post(
            "/api/admin/dry-run",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "alice@example.com", "is_reply": False},
        )
        assert dry_resp.status_code == 200
        dry_data = dry_resp.json()
        assert dry_data["would_inject"] is True
        assert dry_data["effective_source"] == "footer_only"
        assert dry_data["includes_footer"] is True
        assert dry_data["footer_only"] is True
        assert dry_data["resolved_variables"]["department"] == "Platform"


def test_assets_revisions_audit_and_branding_isolation(app_client) -> None:
    _app, client, settings = app_client

    (settings.branding_dir / "settings.json").write_text('{"app_name": "Secret"}', encoding="utf-8")
    (settings.branding_dir / "logo.png").write_bytes(make_test_png())
    assert client.get("/branding/settings.json").status_code == 404
    assert client.get("/branding/logo.png").status_code == 200

    hz = client.get("/healthz")
    assert hz.status_code == 200
    assert hz.json()["database"] == "ok"
    assert hz.headers["x-content-type-options"] == "nosniff"
    assert hz.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in hz.headers["content-security-policy"]

    csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)

    svg_resp = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("logo.png", b'<svg onload="alert(1)"></svg>', "image/png")},
    )
    assert svg_resp.status_code == 400

    png_bytes = make_test_png(60, 30)
    ok_resp = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("company-logo.png", png_bytes, "image/png")},
    )
    assert ok_resp.status_code == 201
    asset = ok_resp.json()
    fetched = client.get(asset["url"])
    assert fetched.status_code == 200
    assert fetched.headers["content-type"] == "image/png"
    assert fetched.headers["x-content-type-options"] == "nosniff"
    # Originals must never be exposed on public /assets/{filename}
    assert client.get(f"/assets/orig_{asset['filename']}").status_code == 404

    dom = client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "rev.example"}).json()
    assert client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "rev.example"}).status_code == 409

    client.put(
        f"/domains/{dom['id']}",
        headers={"X-CSRF-Token": csrf},
        json={
            "is_active": True,
            "allow_overrides": True,
            "inject_on_replies": False,
            "trim_whitespace": True,
            "strip_device_signatures": False,
            "template_html": "<p>V2 Template</p>",
            "footer_enabled": True,
            "footer_html": "<p>V2 Footer</p>",
            "custom_attributes": [],
        },
    )
    revs = client.get(f"/api/admin/domains/{dom['id']}/revisions").json()
    assert len(revs) >= 2
    initial_rev_id = revs[-1]["id"]
    restored = client.post(
        f"/api/admin/domains/{dom['id']}/revisions/{initial_rev_id}/restore",
        headers={"X-CSRF-Token": csrf},
    )
    assert restored.status_code == 200
    assert "Best Regards" in restored.json()["template_html"]
    assert restored.json()["footer_enabled"] is False

    client.post(
        "/api/admin/overrides",
        headers={"X-CSRF-Token": csrf},
        json={"user_email": "someone@rev.example", "html_content": "<p>x</p>", "is_disabled": False},
    )
    del_dom = client.delete(f"/domains/{dom['id']}", headers={"X-CSRF-Token": csrf})
    assert del_dom.status_code == 200
    assert del_dom.json()["deleted_overrides"] == 1

    logs = client.get("/api/admin/audit-logs").json()
    actions = {entry["action"] for entry in logs}
    assert {"asset.upload", "domain.create", "domain.update", "domain.revision.restore", "domain.delete"}.issubset(actions)

    del_asset = client.delete(f"/api/admin/assets/{asset['id']}", headers={"X-CSRF-Token": csrf})
    assert del_asset.status_code == 200
    assert client.get(asset["url"]).status_code == 404


def test_web_ui_render_preview_and_sanitize_endpoints(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "email": "user@example.com",
                        "name": "User One",
                        "attributes": {"title": "Designer", "phone": "555-7777", "office": "NYC"},
                    }
                ]
            },
        )

    settings = build_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

        admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
        dom = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "example.com"}).json()
        client.put(
            f"/domains/{dom['id']}",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "is_active": True,
                "allow_overrides": True,
                "inject_on_replies": False,
                "trim_whitespace": True,
                "strip_device_signatures": False,
                "template_html": "<p>{{ first_name }} - {{ office }}</p>",
                "footer_enabled": True,
                "footer_html": "<p>Domain Footer</p>",
                "custom_attributes": [{"key": "office", "authentik_attr": "office", "label": "Office"}],
            },
        )

        user_csrf = set_auth_session(client, email="user@example.com", is_admin=False, is_user=True, name="User One")
        page = client.get("/")
        assert page.status_code == 200
        assert "cdn.quilljs.com" not in page.text
        assert "cdn.jsdelivr.net" not in page.text
        assert "/static/vendor/quill.js" in page.text
        assert "/static/vendor/alpine.min.js" in page.text
        assert "Includes domain-wide footer" in page.text
        assert not re.search(r"\bon(?:click|load|error|change|submit)=", page.text, re.IGNORECASE)

        prev = client.post(
            "/api/preview",
            headers={"X-CSRF-Token": user_csrf},
            json={"mode": "personal", "html_content": "<p>My Sig <script>alert(1)</script></p>"},
        )
        assert prev.status_code == 200
        pdata = prev.json()
        assert "<script>" not in pdata["html"]
        assert "My Sig" in pdata["html"]
        assert "Domain Footer" in pdata["html"]
        assert pdata["includes_footer"] is True
        assert "Domain Footer" in pdata["text"]

        assert client.post(
            "/api/preview",
            headers={"X-CSRF-Token": user_csrf},
            json={"mode": "domain", "html_content": "<p>x</p>"},
        ).status_code == 403

        san = client.post(
            "/api/sanitize",
            headers={"X-CSRF-Token": user_csrf},
            json={"html_content": "<img src=x onerror=alert(1)><p>Clean</p>"},
        )
        assert san.status_code == 200
        assert "onerror" not in san.json()["html_content"]
        assert "<p>Clean</p>" in san.json()["html_content"]

        ref = client.post("/api/refresh-profile", headers={"X-CSRF-Token": user_csrf})
        assert ref.status_code == 200
        assert ref.json()["variables"]["office"] == "NYC"

        admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
        f_prev = client.post(
            "/api/preview",
            headers={"X-CSRF-Token": admin_csrf},
            json={"mode": "footer", "html_content": "<p>Master Draft</p>", "footer_html": "<p>Footer Draft</p>"},
        )
        assert f_prev.status_code == 200
        fp = f_prev.json()
        assert "Master Draft" in fp["html"]
        assert "Footer Draft" in fp["html"]
        assert fp["includes_footer"] is True


def test_v2_database_migration_and_idempotency(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy_v2.db"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE domains (
            id INTEGER NOT NULL PRIMARY KEY,
            domain_name VARCHAR UNIQUE,
            is_active BOOLEAN,
            allow_overrides BOOLEAN,
            inject_on_replies BOOLEAN,
            trim_whitespace BOOLEAN,
            strip_device_signatures BOOLEAN,
            template_html TEXT
        );
        CREATE TABLE user_overrides (
            id INTEGER NOT NULL PRIMARY KEY,
            user_email VARCHAR UNIQUE,
            html_content TEXT,
            is_disabled BOOLEAN
        );
        CREATE TABLE audit_logs (
            id INTEGER NOT NULL PRIMARY KEY,
            timestamp VARCHAR NOT NULL,
            actor_email VARCHAR NOT NULL,
            action VARCHAR NOT NULL,
            target VARCHAR NOT NULL,
            details_json TEXT NOT NULL
        );
        CREATE TABLE assets (
            id INTEGER NOT NULL PRIMARY KEY,
            filename VARCHAR NOT NULL UNIQUE,
            original_name VARCHAR NOT NULL,
            content_type VARCHAR NOT NULL,
            size_bytes INTEGER NOT NULL,
            uploaded_by VARCHAR NOT NULL,
            created_at VARCHAR NOT NULL
        );
        INSERT INTO domains VALUES (1, 'Example.COM', 1, 1, 1, 1, 0, '<p>Legacy</p>');
        INSERT INTO user_overrides VALUES (1, 'Alice@Example.COM', '<p>Alice</p>', 0);
        INSERT INTO user_overrides VALUES (2, 'Noreply@Example.COM', '', 1);
        INSERT INTO assets VALUES (1, '11111111111111111111111111111111.png', 'old.png', 'image/png', 1234, 'admin@example.com', '2026-01-01T00:00:00Z');
        """
    )
    conn.commit()
    conn.close()

    eng = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    run_migrations(eng)
    run_migrations(eng)

    check = sqlite3.connect(db_file)
    d_row = check.execute(
        "SELECT domain_name, template_html, footer_enabled, footer_html, custom_attributes_json FROM domains WHERE id=1"
    ).fetchone()
    assert d_row == ("example.com", "<p>Legacy</p>", 0, "", "[]")

    o_rows = check.execute("SELECT user_email, is_disabled, set_by_admin FROM user_overrides ORDER BY id").fetchall()
    assert o_rows == [
        ("alice@example.com", 0, 0),
        ("noreply@example.com", 1, 0),
    ]

    a_row = check.execute("SELECT scope, all_domains, visible_to_users, counts_toward_quota, original_size_bytes FROM assets WHERE id=1").fetchone()
    assert a_row == ("global", 1, 1, 0, 1234)
    ver_row = check.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
    assert ver_row[0] == CURRENT_SCHEMA_VERSION
    check.close()
    eng.dispose()


def test_three_tier_rbac_scoped_domain_admin_and_idor(tmp_path: Path) -> None:
    def ak_handler(request: httpx.Request) -> httpx.Response:
        email = request.url.params.get("email", "")
        if email == "super@alpha.example":
            return httpx.Response(
                200,
                json={"results": [{"email": email, "name": "Super", "attributes": {}, "groups_obj": [{"name": "signature-admins"}]}]},
            )
        return httpx.Response(
            200,
            json={"results": [{"email": email, "name": "Regular", "attributes": {"title": "Mgr"}, "groups_obj": [{"name": "signature-users"}]}]},
        )

    settings = build_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(ak_handler))
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

        alpha = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "alpha.example"}).json()
        beta = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "beta.example"}).json()
        beta_ov = client.post(
            "/api/admin/overrides",
            headers={"X-CSRF-Token": admin_csrf},
            json={"user_email": "victim@beta.example", "html_content": "<p>Beta</p>", "is_disabled": False},
        ).json()

        # Global Admin cannot appear or be added in Access Control (neither self nor Authentik signature-admins)
        assert client.post(
            "/api/admin/access-control",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "global@example.com", "domain_ids": [alpha["id"]], "signature_emails": []},
        ).status_code == 400
        assert client.post(
            "/api/admin/access-control",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "super@alpha.example", "domain_ids": [alpha["id"]], "signature_emails": []},
        ).status_code == 400

        # Grant domadmin@alpha.example admin rights ONLY on alpha.example
        deleg = client.post(
            "/api/admin/access-control",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "domadmin@alpha.example", "domain_ids": [alpha["id"]], "signature_emails": [], "notes": "Alpha manager"},
        )
        assert deleg.status_code == 201
        deleg_id = deleg.json()["id"]

        # Authentik USER_GROUP still strictly required even if listed in Access Control
        client.post(
            "/api/admin/access-control",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "nogroup@alpha.example", "domain_ids": [alpha["id"]], "signature_emails": []},
        )
        nogrp_csrf = set_auth_session(client, email="nogroup@alpha.example", is_admin=False, is_user=False)
        assert client.get("/domains/").status_code == 403
        assert client.get("/").status_code == 403

        # Now act as Scoped Domain Admin domadmin@alpha.example
        dom_csrf = set_auth_session(client, email="domadmin@alpha.example", is_admin=False, is_user=True)
        page = client.get("/")
        assert page.status_code == 200
        assert not re.search(r"\bon(?:click|load|error|change|submit)=", page.text, re.IGNORECASE)
        assert "Access Control" not in page.text

        dom_list = client.get("/domains/").json()
        assert [d["domain_name"] for d in dom_list] == ["alpha.example"]

        # Allowed actions strictly inside alpha.example
        assert client.put(
            f"/domains/{alpha['id']}",
            headers={"X-CSRF-Token": dom_csrf},
            json={
                "is_active": True,
                "allow_overrides": True,
                "inject_on_replies": False,
                "trim_whitespace": True,
                "strip_device_signatures": False,
                "template_html": "<p>Alpha Updated</p>",
                "footer_enabled": False,
                "footer_html": "",
                "custom_attributes": [],
            },
        ).status_code == 200
        assert client.post(
            "/api/admin/overrides",
            headers={"X-CSRF-Token": dom_csrf},
            json={"user_email": "staff@alpha.example", "html_content": "<p>Staff</p>"},
        ).status_code == 200
        assert client.post(
            "/api/admin/dry-run",
            headers={"X-CSRF-Token": dom_csrf},
            json={"email": "staff@alpha.example"},
        ).status_code == 200
        assert client.post(
            "/api/preview",
            headers={"X-CSRF-Token": dom_csrf},
            json={"mode": "domain", "domain_name": "alpha.example", "html_content": "<p>Hi</p>"},
        ).status_code == 200

        # Blocked Global-Admin-only and unassigned beta.example routes (403 IDOR prevention!)
        assert client.post("/domains/", headers={"X-CSRF-Token": dom_csrf}, json={"domain_name": "new.example"}).status_code == 403
        assert client.delete(f"/domains/{alpha['id']}", headers={"X-CSRF-Token": dom_csrf}).status_code == 403
        assert client.put(
            f"/domains/{beta['id']}",
            headers={"X-CSRF-Token": dom_csrf},
            json={
                "is_active": True, "allow_overrides": True, "inject_on_replies": False,
                "trim_whitespace": True, "strip_device_signatures": False, "template_html": "<p>Hack</p>",
            },
        ).status_code == 403
        assert client.get("/api/admin/overrides/beta.example").status_code == 403
        assert client.delete(f"/api/admin/overrides/{beta_ov['id']}", headers={"X-CSRF-Token": dom_csrf}).status_code == 403
        assert client.post("/api/admin/dry-run", headers={"X-CSRF-Token": dom_csrf}, json={"email": "victim@beta.example"}).status_code == 403
        assert client.post("/api/preview", headers={"X-CSRF-Token": dom_csrf}, json={"mode": "domain", "domain_name": "beta.example", "html_content": "<p>x</p>"}).status_code == 403
        assert client.get(f"/api/admin/domains/{beta['id']}/revisions").status_code == 403
        assert client.get("/api/admin/access-control").status_code == 403
        assert client.get("/api/admin/branding").status_code == 403
        assert client.get("/api/admin/settings").status_code == 403
        assert client.get("/api/admin/backups").status_code == 403
        assert client.get("/api/admin/updates/status").status_code == 403

        # Revocation takes effect immediately without renewing session cookie!
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
        assert client.delete(f"/api/admin/access-control/{deleg_id}", headers={"X-CSRF-Token": admin_csrf}).status_code == 200

        set_auth_session(client, email="domadmin@alpha.example", is_admin=False, is_user=True)
        assert client.get("/domains/").status_code == 403


def test_domain_admin_audit_log_toggle_and_filtering(app_client) -> None:
    _app, client, _settings = app_client
    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    alpha = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "alpha.example"}).json()
    client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "beta.example"})
    client.post(
        "/api/admin/access-control",
        headers={"X-CSRF-Token": admin_csrf},
        json={"email": "domadmin@alpha.example", "domain_ids": [alpha["id"]], "signature_emails": []},
    )
    client.post(
        "/api/admin/overrides",
        headers={"X-CSRF-Token": admin_csrf},
        json={"user_email": "a@alpha.example", "html_content": "<p>A</p>"},
    )
    client.post(
        "/api/admin/overrides",
        headers={"X-CSRF-Token": admin_csrf},
        json={"user_email": "b@beta.example", "html_content": "<p>B</p>"},
    )

    set_auth_session(client, email="domadmin@alpha.example", is_admin=False, is_user=True)
    scoped_logs = client.get("/api/admin/audit-logs")
    assert scoped_logs.status_code == 200
    rows = scoped_logs.json()
    assert len(rows) > 0
    assert all(r["domain_name"] == "alpha.example" for r in rows)

    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    assert client.put(
        "/api/admin/settings",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "domain_admin_audit_log_enabled": False,
            "upload_max_file_bytes": 1_048_576,
            "upload_max_count_per_user": 0,
            "upload_max_user_total_bytes": 10_485_760,
            "upload_max_domain_total_bytes": 52_428_800,
        },
    ).status_code == 200

    set_auth_session(client, email="domadmin@alpha.example", is_admin=False, is_user=True)
    assert client.get("/api/admin/audit-logs").status_code == 403


def test_multi_signature_delegation_and_attribute_isolation(tmp_path: Path) -> None:
    def ak_handler(request: httpx.Request) -> httpx.Response:
        email = request.url.params.get("email", "")
        if email == "alice@alpha.example":
            return httpx.Response(
                200,
                json={"results": [{"email": email, "name": "Alice Boss", "attributes": {"title": "CEO", "phone": "999-0001"}}]},
            )
        return httpx.Response(200, json={"results": []})

    settings = build_test_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(ak_handler))
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
        client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "alpha.example"})
        beta = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "beta.example"}).json()
        client.put(
            f"/domains/{beta['id']}",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "is_active": True, "allow_overrides": True, "inject_on_replies": False,
                "trim_whitespace": True, "strip_device_signatures": False,
                "template_html": "<p>{{ first_name }} {{ title }}</p>",
                "footer_enabled": True, "footer_html": "<p>Beta Footer</p>", "custom_attributes": [],
            },
        )
        client.post(
            "/api/admin/overrides",
            headers={"X-CSRF-Token": admin_csrf},
            json={"user_email": "locked@beta.example", "html_content": "", "is_disabled": True, "set_by_admin": True},
        )
        client.post(
            "/api/admin/access-control",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "email": "alice@alpha.example",
                "domain_ids": [],
                "signature_emails": ["sales@beta.example", "locked@beta.example"],
            },
        )

        alice_csrf = set_auth_session(
            client,
            email="alice@alpha.example",
            is_admin=False,
            is_user=True,
            name="Alice Boss",
            attributes={"title": "CEO", "phone": "999-0001"},
        )
        # Sales alias must NOT receive Alice's personal CEO title!
        sales_state = client.get("/api/my-signature?email=sales@beta.example").json()
        assert sales_state["can_edit"] is True
        assert sales_state["variables"]["title"] == ""
        assert sales_state["variables"]["email"] == "sales@beta.example"

        assert client.post(
            "/api/my-signature",
            headers={"X-CSRF-Token": alice_csrf},
            json={"target_email": "sales@beta.example", "html_content": "<p>Beta Sales Team</p>"},
        ).status_code == 200

        prev = client.post(
            "/api/preview",
            headers={"X-CSRF-Token": alice_csrf},
            json={"mode": "personal", "target_email": "sales@beta.example", "html_content": "<p>Draft</p>"},
        )
        assert prev.status_code == 200
        assert "Beta Footer" in prev.json()["html"]

        delivered = client.get("/api/signature/sales@beta.example", headers={"X-Engine-Key": TEST_ENGINE_KEY}).json()
        assert "Beta Sales Team" in delivered["html"]

        # Locked delegated alias stays locked; unassigned alias returns 403
        assert client.post(
            "/api/my-signature",
            headers={"X-CSRF-Token": alice_csrf},
            json={"target_email": "locked@beta.example", "html_content": "<p>x</p>"},
        ).status_code == 403
        assert client.get("/api/my-signature?email=other@beta.example").status_code == 403
        assert client.post(
            "/api/preview",
            headers={"X-CSRF-Token": alice_csrf},
            json={"mode": "personal", "target_email": "other@beta.example", "html_content": "<p>x</p>"},
        ).status_code == 403


def test_reworked_assets_quotas_permissions_and_non_destructive_editor(app_client) -> None:
    _app, client, settings = app_client
    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    alpha = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "alpha.example"}).json()
    beta = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "beta.example"}).json()

    # Lock allow_overrides on alpha -> regular user cannot upload personal images
    client.put(
        f"/domains/{alpha['id']}",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "is_active": True, "allow_overrides": False, "inject_on_replies": False,
            "trim_whitespace": True, "strip_device_signatures": False, "template_html": "<p>T</p>",
        },
    )
    user_csrf = set_auth_session(client, email="u1@alpha.example", is_admin=False, is_user=True)
    assert client.post(
        "/api/assets/personal",
        headers={"X-CSRF-Token": user_csrf},
        files={"file": ("u.png", make_test_png(), "image/png")},
    ).status_code == 403

    # Unlock allow_overrides and set strict quotas (max count=2, max file=100KB, user total=200KB, domain total=120KB)
    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    client.put(
        f"/domains/{alpha['id']}",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "is_active": True, "allow_overrides": True, "inject_on_replies": False,
            "trim_whitespace": True, "strip_device_signatures": False, "template_html": "<p>T</p>",
        },
    )
    assert client.put(
        "/api/admin/settings",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "domain_admin_audit_log_enabled": True,
            "upload_max_file_bytes": 100_000,
            "upload_max_count_per_user": 2,
            "upload_max_user_total_bytes": 200_000,
            "upload_max_domain_total_bytes": 120_000,
        },
    ).status_code == 200

    # Global Admin uploads big noisy JPEG (>100KB) as global asset assigned ONLY to alpha, editable by domain admin, NOT counted toward domain quota!
    noisy_png = make_test_jpeg_with_exif(300, 150)
    g_resp = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": admin_csrf},
        data={
            "scope": "global",
            "all_domains": "false",
            "assigned_domain_ids": json.dumps([alpha["id"]]),
            "visible_to_users": "true",
            "domain_admin_can_edit": "true",
        },
        files={"file": ("global.jpg", noisy_png, "image/jpeg")},
    )
    assert g_resp.status_code == 201
    g_asset = g_resp.json()
    assert g_asset["counts_toward_quota"] is False
    # Verify EXIF stripped on stored image
    stored_jpg = (settings.assets_dir / g_asset["filename"]).read_bytes()
    assert b"SecretCameraVendor" not in stored_jpg

    # Global Asset assigned ONLY to alpha with visible=false global asset test:
    hidden_g = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": admin_csrf},
        data={"scope": "global", "all_domains": "true", "visible_to_users": "false", "domain_admin_can_edit": "false"},
        files={"file": ("locked-global.png", make_test_png(120, 60), "image/png")},
    ).json()

    # Delegate domadmin@alpha.example
    client.post(
        "/api/admin/access-control",
        headers={"X-CSRF-Token": admin_csrf},
        json={"email": "domadmin@alpha.example", "domain_ids": [alpha["id"]], "signature_emails": []},
    )

    # Personal user uploads 2 JPEG/PNG assets, hits count=2 limit on 3rd
    user_csrf = set_auth_session(client, email="u1@alpha.example", is_admin=False, is_user=True)
    p1 = client.post("/api/assets/personal", headers={"X-CSRF-Token": user_csrf}, files={"file": ("a.jpg", make_test_jpeg_with_exif(200, 100), "image/jpeg")})
    assert p1.status_code == 201
    p1_data = p1.json()
    assert p1_data["orig_width"] == 200 and p1_data["orig_height"] == 100
    assert client.post("/api/assets/personal", headers={"X-CSRF-Token": user_csrf}, files={"file": ("b.png", make_test_png(), "image/png")}).status_code == 201
    assert client.post("/api/assets/personal", headers={"X-CSRF-Token": user_csrf}, files={"file": ("c.png", make_test_png(), "image/png")}).status_code == 403

    # Non-destructive rotate + crop + resize + revert on personal image
    edit_res = client.post(
        f"/api/assets/{p1_data['id']}/edit",
        headers={"X-CSRF-Token": user_csrf},
        json={"rotate": 90, "flip_h": True, "flip_v": False, "crop": {"x": 10, "y": 10, "w": 60, "h": 60}, "resize_w": 50, "resize_h": 50},
    )
    assert edit_res.status_code == 200
    edited = edit_res.json()
    assert edited["width"] == 50 and edited["height"] == 50
    assert edited["orig_width"] == 200 and edited["orig_height"] == 100
    assert edited["edit_version"] == p1_data["edit_version"] + 1
    assert "immutable" not in client.get(edited["url"]).headers["cache-control"]

    rev_res = client.post(f"/api/assets/{p1_data['id']}/revert", headers={"X-CSRF-Token": user_csrf})
    assert rev_res.status_code == 200
    reverted = rev_res.json()
    assert reverted["width"] == 200 and reverted["height"] == 100

    # Personal picker hides hidden_g (visible_to_users=False) and shows g_asset + personal
    picker_urls = {a["id"] for a in client.get("/api/assets?context=personal&domain_name=alpha.example").json()}
    assert p1_data["id"] in picker_urls
    assert g_asset["id"] in picker_urls
    assert hidden_g["id"] not in picker_urls

    # Scoped Domain Admin can edit g_asset (domain_admin_can_edit=True) but CANNOT edit hidden_g or delete g_asset!
    dom_csrf = set_auth_session(client, email="domadmin@alpha.example", is_admin=False, is_user=True)
    assert client.post(
        f"/api/assets/{g_asset['id']}/edit",
        headers={"X-CSRF-Token": dom_csrf},
        json={"rotate": 180, "flip_h": False, "flip_v": False, "crop": None, "resize_w": 120, "resize_h": 60},
    ).status_code == 200
    assert client.post(
        f"/api/assets/{hidden_g['id']}/edit",
        headers={"X-CSRF-Token": dom_csrf},
        json={"rotate": 90},
    ).status_code == 403
    assert client.delete(f"/api/assets/{g_asset['id']}", headers={"X-CSRF-Token": dom_csrf}).status_code == 403
    # Nor can Domain Admin edit or read u1's personal original asset
    assert client.get(f"/api/assets/{p1_data['id']}/original").status_code == 403

    # Domain Admin CAN upload domain asset for alpha (403 for beta) and stays under domain quota
    assert client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": dom_csrf},
        data={"scope": "domain", "domain_id": str(beta["id"]), "visible_to_users": "true"},
        files={"file": ("d.png", make_test_png(), "image/png")},
    ).status_code == 403
    dom_up = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": dom_csrf},
        data={"scope": "domain", "domain_id": str(alpha["id"]), "visible_to_users": "true"},
        files={"file": ("d.png", make_test_png(), "image/png")},
    )
    assert dom_up.status_code == 201
    assert dom_up.json()["counts_toward_quota"] is True


def test_branding_ui_management_and_readonly_handling(app_client, monkeypatch: pytest.MonkeyPatch) -> None:
    _app, client, settings = app_client
    user_csrf = set_auth_session(client, email="u@example.com", is_admin=False, is_user=True)
    assert client.get("/api/admin/branding").status_code == 403
    assert client.put("/api/admin/branding", headers={"X-CSRF-Token": user_csrf}, json={"app_name": "X", "app_color": "#111111"}).status_code == 403

    admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
    assert client.put(
        "/api/admin/branding",
        headers={"X-CSRF-Token": admin_csrf},
        json={"app_name": "Acme Mail Signatures", "app_color": "#22c55e"},
    ).status_code == 200
    # Upload JPEG as logo -> normalized safely to PNG
    assert client.post(
        "/api/admin/branding/logo",
        headers={"X-CSRF-Token": admin_csrf},
        files={"file": ("logo.jpg", make_test_jpeg_with_exif(120, 40), "image/jpeg")},
    ).status_code == 200
    assert (settings.branding_dir / "logo.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n")

    assert client.post(
        "/api/admin/branding/favicon",
        headers={"X-CSRF-Token": admin_csrf},
        files={"file": ("fav.png", make_test_png(64, 64), "image/png")},
    ).status_code == 200
    assert (settings.branding_dir / "favicon.ico").read_bytes().startswith(b"\x00\x00\x01\x00")

    page = client.get("/")
    assert "Acme Mail Signatures" in page.text
    assert "#22c55e" in page.text

    # Read-only branding directory reports writable=False and returns clean 400
    monkeypatch.setattr("main.is_branding_dir_writable", lambda _p: False)
    assert client.get("/api/admin/branding").json()["writable"] is False
    assert client.put(
        "/api/admin/branding",
        headers={"X-CSRF-Token": admin_csrf},
        json={"app_name": "Nope", "app_color": "#000000"},
    ).status_code == 400


def test_backups_encrypted_export_scheduler_and_restore(app_client) -> None:
    app, client, settings = app_client
    settings.env_file_path.write_text('SECRET_KEY="' + TEST_SECRET_KEY + '"\nCUSTOM_VAR="keep-me"\n', encoding="utf-8")
    admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)

    dom = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "restore.example"}).json()
    asset = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": admin_csrf},
        files={"file": ("logo.png", make_test_png(50, 25), "image/png")},
    ).json()
    client.put("/api/admin/branding", headers={"X-CSRF-Token": admin_csrf}, json={"app_name": "RestoredCo", "app_color": "#ff5500"})

    # Server backup excludes .env
    bak_resp = client.post("/api/admin/backups", headers={"X-CSRF-Token": admin_csrf})
    assert bak_resp.status_code == 201
    bak_name = bak_resp.json()["filename"]
    dl_bytes = client.get(f"/api/admin/backups/{bak_name}/download").content
    with tarfile.open(fileobj=io.BytesIO(dl_bytes), mode="r:gz") as tf:
        names = set(tf.getnames())
        assert "manifest.json" in names
        assert "opensigweave.db" in names
        assert ".env" not in names

    # Encrypted export includes .env
    enc_resp = client.post(
        "/api/admin/backups/export-encrypted",
        headers={"X-CSRF-Token": admin_csrf},
        json={"passphrase": "SuperStrongPassphrase123!", "include_env": True},
    )
    assert enc_resp.status_code == 200
    enc_bytes = enc_resp.content

    # Wipe domain, branding, and .env
    client.delete(f"/domains/{dom['id']}", headers={"X-CSRF-Token": admin_csrf})
    client.put("/api/admin/branding", headers={"X-CSRF-Token": admin_csrf}, json={"app_name": "WipedCo", "app_color": "#000000"})
    settings.env_file_path.write_text("WIPED=1\n", encoding="utf-8")

    # Wrong passphrase rejected
    bad_restore = client.post(
        "/api/admin/backups/restore",
        headers={"X-CSRF-Token": admin_csrf},
        data={"passphrase": "WrongPassword999", "restore_branding": "true", "restore_env": "true"},
        files={"file": ("bak.oswbak.enc", enc_bytes, "application/octet-stream")},
    )
    assert bad_restore.status_code == 400

    # Malicious path-traversal archive rejected cleanly
    evil_buf = io.BytesIO()
    with tarfile.open(fileobj=evil_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("../evil.txt")
        data = b"pwn"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    evil_resp = client.post(
        "/api/admin/backups/restore",
        headers={"X-CSRF-Token": admin_csrf},
        files={"file": ("evil.tar.gz", evil_buf.getvalue(), "application/gzip")},
    )
    assert evil_resp.status_code == 400

    # Valid encrypted restore brings everything back AND creates pre-restore safety snapshot
    ok_restore = client.post(
        "/api/admin/backups/restore",
        headers={"X-CSRF-Token": admin_csrf},
        data={"passphrase": "SuperStrongPassphrase123!", "restore_branding": "true", "restore_env": "true"},
        files={"file": ("bak.oswbak.enc", enc_bytes, "application/octet-stream")},
    )
    assert ok_restore.status_code == 200
    rdata = ok_restore.json()
    assert rdata["branding_restored"] is True
    assert rdata["env_restored"] is True
    assert "pre-restore" in rdata["pre_restore_backup"]
    assert 'CUSTOM_VAR="keep-me"' in settings.env_file_path.read_text(encoding="utf-8")
    assert any(d["domain_name"] == "restore.example" for d in client.get("/domains/").json())
    assert client.get("/api/admin/branding").json()["app_name"] == "RestoredCo"
    assert client.get(asset["url"]).status_code == 200

    # Schedule & pruning checks
    assert client.put(
        "/api/admin/backups/schedule",
        headers={"X-CSRF-Token": admin_csrf},
        json={"enabled": True, "frequency": "daily", "hour_utc": 0, "weekday": 0, "interval_hours": 24, "retention_count": 1},
    ).status_code == 200
    assert is_scheduled_backup_due({"backup_schedule_enabled": "true", "backup_schedule_frequency": "daily", "backup_schedule_hour_utc": "0", "backup_last_run_at": ""}, now=datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)) is True
    tick = run_scheduled_backup_tick(settings, app.state.engine)
    assert tick is not None and tick["trigger"] == "scheduled"
    # Second scheduled backup on another timestamp prunes the first down to keep=1 while leaving manual backup intact
    from backups import save_backup_to_disk
    save_backup_to_disk(settings, app.state.engine, trigger="scheduled")
    assert prune_scheduled_backups(settings, 1) >= 1


@pytest.mark.asyncio
async def test_updates_github_check_lua_alert_and_deploy_modes(tmp_path: Path) -> None:
    def gh_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/releases/latest"):
            return httpx.Response(
                200,
                json={
                    "tag_name": "v99.0.0",
                    "body": "Big release",
                    "html_url": "https://github.com/TylerHats/OpenSigWeave/releases/tag/v99.0.0",
                    "published_at": "2026-12-06T00:00:00Z",
                },
            )
        if path.endswith("/commits/main"):
            return httpx.Response(
                200,
                json={
                    "sha": "a" * 40,
                    "html_url": "https://github.com/TylerHats/OpenSigWeave/commit/" + "a" * 40,
                    "commit": {"message": "Alpha commit", "author": {"date": "2026-12-06T01:00:00Z"}},
                },
            )
        if "/compare/" in path:
            return httpx.Response(
                200,
                json={
                    "html_url": "https://github.com/TylerHats/OpenSigWeave/compare/v1...v99",
                    "files": [{"filename": "rspamd/opensigweave.lua"}],
                },
            )
        return httpx.Response(404)

    settings = build_test_settings(tmp_path, deploy_mode="bare_metal", build_commit="b" * 40)
    app = create_app(settings)
    with TestClient(app) as client:
        # Test UpdaterStatusCache directly with mock HTTP transport
        status_stable = await app.state.updater_cache.check_updates(
            settings,
            channel="stable",
            force=True,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(gh_handler)),
        )
        assert status_stable["update_available"] is True
        assert status_stable["latest_ref"] == "v99.0.0"
        assert status_stable["lua_changed"] is True

        status_alpha = await app.state.updater_cache.check_updates(
            settings,
            channel="alpha",
            force=True,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(gh_handler)),
        )
        assert status_alpha["update_available"] is True
        assert status_alpha["latest_ref"] == "a" * 40
        assert status_alpha["lua_changed"] is True

        admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
        # Reject malformed tag injection
        assert client.post(
            "/api/admin/updates/apply",
            headers={"X-CSRF-Token": admin_csrf},
            json={"channel": "stable", "target_ref": "v99.0.0; rm -rf /"},
        ).status_code == 400

        # Valid bare-metal queue creates pre-update backup and update-request.json
        q_resp = client.post(
            "/api/admin/updates/apply",
            headers={"X-CSRF-Token": admin_csrf},
            json={"channel": "stable", "target_ref": "v99.0.0"},
        )
        assert q_resp.status_code == 200
        req_file = settings.data_dir / "update-request.json"
        assert req_file.is_file()
        assert json.loads(req_file.read_text(encoding="utf-8"))["target_ref"] == "v99.0.0"

    # Docker mode restricts channel to stable and locks out bare-metal apply
    docker_settings = build_test_settings(tmp_path / "docker_inst", deploy_mode="docker")
    docker_app = create_app(docker_settings)
    with TestClient(docker_app) as d_client:
        d_csrf = set_auth_session(d_client, email="admin@example.com", is_admin=True, is_user=True)
        assert d_client.put("/api/admin/updates/settings", headers={"X-CSRF-Token": d_csrf}, json={"channel": "alpha"}).status_code == 400
        assert d_client.post("/api/admin/updates/apply", headers={"X-CSRF-Token": d_csrf}, json={"channel": "stable", "target_ref": "v99.0.0"}).status_code == 400


def test_csp_inline_event_check_across_all_roles(app_client) -> None:
    _app, client, _settings = app_client
    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    alpha = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "alpha.example"}).json()
    client.post(
        "/api/admin/access-control",
        headers={"X-CSRF-Token": admin_csrf},
        json={"email": "scoped@alpha.example", "domain_ids": [alpha["id"]], "signature_emails": ["alias@alpha.example"]},
    )

    for email, is_admin, expected_snippets in [
        ("global@example.com", True, ["Access Control", "Branding &amp; Settings", "Backups", "Updates"]),
        ("scoped@alpha.example", False, ["Managing Email Signature For", "Managed Domains"]),
        ("plain@alpha.example", False, ["My Images"]),
    ]:
        set_auth_session(client, email=email, is_admin=is_admin, is_user=True)
        res = client.get("/")
        assert res.status_code == 200
        for snippet in expected_snippets:
            assert snippet in res.text
        assert "sysForm" not in res.text
        assert not re.search(r"\bon(?:click|load|error|change|submit)=", res.text, re.IGNORECASE)


def test_ui_authentik_token_encryption_and_precedence(tmp_path: Path) -> None:
    unset_settings = build_test_settings(tmp_path / "unset", authentik_api_token="")
    app = create_app(unset_settings)

    with TestClient(app) as client:
        user_csrf = set_auth_session(client, email="user@example.com", is_admin=False, is_user=True)
        assert (
            client.put(
                "/api/admin/settings/authentik-token",
                headers={"X-CSRF-Token": user_csrf},
                json={"token": "forbidden"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/admin/settings/test-authentik",
                headers={"X-CSRF-Token": user_csrf},
                json={},
            ).status_code
            == 403
        )

        admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
        init_settings = client.get("/api/admin/settings").json()
        assert init_settings["authentik_token_source"] == "none"
        assert init_settings["authentik_token_configured"] is False
        assert init_settings["authentik_url_configured"] is True

        save_res = client.put(
            "/api/admin/settings/authentik-token",
            headers={"X-CSRF-Token": admin_csrf},
            json={"token": "ak-ui-secret-token-123"},
        )
        assert save_res.status_code == 200
        save_data = save_res.json()
        assert save_data["authentik_token_configured"] is True
        assert save_data["authentik_token_source"] == "ui"

        conn = sqlite3.connect(str(unset_settings.data_dir / "opensigweave.db"))
        try:
            row = conn.execute("SELECT value FROM app_settings WHERE key='authentik_api_token_enc'").fetchone()
        finally:
            conn.close()
        assert row is not None
        enc_val = str(row[0])
        assert enc_val.startswith("enc:v1:")
        assert "ak-ui-secret-token-123" not in enc_val
        assert decrypt_app_secret(enc_val, unset_settings.secret_key) == "ak-ui-secret-token-123"

        def ak_test_handler(request: httpx.Request) -> httpx.Response:
            auth = request.headers.get("Authorization", "")
            if auth in ("Bearer ak-ui-secret-token-123", "Bearer override-tok"):
                return httpx.Response(200, json={"results": []})
            return httpx.Response(401, json={"detail": "Invalid token"})

        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(ak_test_handler))

        ok_res = client.post("/api/admin/settings/test-authentik", headers={"X-CSRF-Token": admin_csrf}, json={})
        assert ok_res.status_code == 200
        assert ok_res.json()["ok"] is True
        assert ok_res.json()["status_code"] == 200

        override_res = client.post(
            "/api/admin/settings/test-authentik",
            headers={"X-CSRF-Token": admin_csrf},
            json={"token": "override-tok"},
        )
        assert override_res.status_code == 200
        assert override_res.json()["ok"] is True

        bad_res = client.post(
            "/api/admin/settings/test-authentik",
            headers={"X-CSRF-Token": admin_csrf},
            json={"token": "wrong-tok"},
        )
        assert bad_res.status_code == 200
        assert bad_res.json()["ok"] is False
        assert bad_res.json()["status_code"] == 401

    # New app instance over same SQLite DB must hydrate runtime Authentik token from encrypted store.
    restarted_app = create_app(unset_settings)
    with TestClient(restarted_app) as client2:
        assert restarted_app.state.authentik_client.effective_token == "ak-ui-secret-token-123"
        admin_csrf2 = set_auth_session(client2, email="admin@example.com", is_admin=True, is_user=True)
        assert client2.get("/api/admin/settings").json()["authentik_token_source"] == "ui"

        clear_res = client2.put(
            "/api/admin/settings/authentik-token",
            headers={"X-CSRF-Token": admin_csrf2},
            json={"token": ""},
        )
        assert clear_res.status_code == 200
        assert clear_res.json()["authentik_token_configured"] is False
        assert clear_res.json()["authentik_token_source"] == "none"

    # Environment-provided token takes precedence and locks UI token modification.
    env_settings = build_test_settings(tmp_path / "envset", authentik_api_token="env-token-xyz")
    env_app = create_app(env_settings)
    with TestClient(env_app) as env_client:
        env_csrf = set_auth_session(env_client, email="admin@example.com", is_admin=True, is_user=True)
        assert env_client.get("/api/admin/settings").json()["authentik_token_source"] == "env"
        assert (
            env_client.put(
                "/api/admin/settings/authentik-token",
                headers={"X-CSRF-Token": env_csrf},
                json={"token": "attempted-override"},
            ).status_code
            == 400
        )


def test_access_control_authentik_check_email_and_flagged_rows(tmp_path: Path) -> None:
    settings = build_test_settings(tmp_path)
    app = create_app(settings)

    def ak_dir_handler(request: httpx.Request) -> httpx.Response:
        email = (request.url.params.get("email") or "").lower()
        directory = {
            "promoted.admin@example.com": {
                "email": "promoted.admin@example.com",
                "name": "Promoted Admin",
                "groups_obj": [{"name": "signature-users"}, {"name": "signature-admins"}],
            },
            "valid.delegate@example.com": {
                "email": "valid.delegate@example.com",
                "name": "Valid Delegate",
                "groups_obj": [{"name": "signature-users"}],
            },
            "no.group@example.com": {
                "email": "no.group@example.com",
                "name": "No Group",
                "groups_obj": [{"name": "other-group"}],
            },
        }
        rec = directory.get(email)
        return httpx.Response(200, json={"results": [rec] if rec else []})

    with TestClient(app) as client:
        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(ak_dir_handler))
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

        chk_self = client.get("/api/admin/access-control/check-email", params={"email": "global@example.com"}).json()
        assert chk_self["status_level"] == "blocked"

        chk_admin = client.get("/api/admin/access-control/check-email", params={"email": "promoted.admin@example.com"}).json()
        assert chk_admin["status_level"] == "blocked"
        assert chk_admin["in_admin_group"] is True

        chk_nogrp = client.get("/api/admin/access-control/check-email", params={"email": "no.group@example.com"}).json()
        assert chk_nogrp["status_level"] == "warning"
        assert chk_nogrp["in_user_group"] is False

        chk_ok = client.get("/api/admin/access-control/check-email", params={"email": "valid.delegate@example.com"}).json()
        assert chk_ok["status_level"] == "ok"
        assert chk_ok["in_user_group"] is True

        chk_miss = client.get("/api/admin/access-control/check-email", params={"email": "missing@example.com"}).json()
        assert chk_miss["status_level"] == "warning"
        assert chk_miss["found"] is False

        # Reject adding an account belonging to ADMIN_GROUP.
        assert (
            client.post(
                "/api/admin/access-control",
                headers={"X-CSRF-Token": admin_csrf},
                json={"email": "promoted.admin@example.com", "domain_ids": [], "signature_emails": []},
            ).status_code
            == 400
        )

        # Create valid + missing-group entries via API.
        assert (
            client.post(
                "/api/admin/access-control",
                headers={"X-CSRF-Token": admin_csrf},
                json={"email": "valid.delegate@example.com", "domain_ids": [], "signature_emails": ["alias@example.com"]},
            ).status_code
            in (200, 201)
        )
        assert (
            client.post(
                "/api/admin/access-control",
                headers={"X-CSRF-Token": admin_csrf},
                json={"email": "no.group@example.com", "domain_ids": [], "signature_emails": ["nogrp@example.com"]},
            ).status_code
            in (200, 201)
        )

        # Seed a legacy delegated entry for a user later promoted to signature-admins.
        conn = sqlite3.connect(str(settings.data_dir / "opensigweave.db"))
        try:
            conn.execute(
                "INSERT INTO delegated_users (email, notes, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                ("promoted.admin@example.com", "legacy", "global@example.com", "2026-12-06T00:00:00Z", "2026-12-06T00:00:00Z"),
            )
            conn.commit()
        finally:
            conn.close()

        rows = {row["email"]: row for row in client.get("/api/admin/access-control").json()}
        assert set(rows.keys()) == {"promoted.admin@example.com", "valid.delegate@example.com", "no.group@example.com"}

        assert rows["promoted.admin@example.com"]["authentik_status"]["disabled_by_admin_group"] is True
        assert rows["promoted.admin@example.com"]["authentik_status"]["in_admin_group"] is True

        assert rows["valid.delegate@example.com"]["authentik_status"]["disabled_by_admin_group"] is False
        assert rows["valid.delegate@example.com"]["authentik_status"]["found"] is True
        assert rows["valid.delegate@example.com"]["authentik_status"]["in_user_group"] is True

        assert rows["no.group@example.com"]["authentik_status"]["disabled_by_admin_group"] is False
        assert rows["no.group@example.com"]["authentik_status"]["in_user_group"] is False
        assert "signature-users" in rows["no.group@example.com"]["authentik_status"]["warning"]


def test_asset_usage_warning_and_orphan_cleanup(app_client) -> None:
    _app, client, _settings = app_client
    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

    dom1 = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "use1.example"}).json()
    dom2 = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "use2.example"}).json()

    used_res = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": admin_csrf},
        data={"scope": "global", "all_domains": "true", "visible_to_users": "true"},
        files={"file": ("used.png", make_test_png(), "image/png")},
    )
    assert used_res.status_code in (200, 201)
    used_asset = used_res.json()

    orphan_res = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": admin_csrf},
        data={"scope": "global", "all_domains": "true", "visible_to_users": "true"},
        files={"file": ("orphan.png", make_test_png(color=(90, 90, 90)), "image/png")},
    )
    assert orphan_res.status_code in (200, 201)
    orphan_asset = orphan_res.json()

    img_html = f'<p><img src="http://testserver/api/assets/{used_asset["filename"]}"></p>'
    assert (
        client.put(
            f"/domains/{dom1['id']}",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "is_active": True,
                "allow_overrides": True,
                "inject_on_replies": False,
                "trim_whitespace": True,
                "strip_device_signatures": False,
                "template_html": img_html,
            },
        ).status_code
        == 200
    )
    assert (
        client.put(
            f"/domains/{dom2['id']}",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "is_active": True,
                "allow_overrides": True,
                "inject_on_replies": False,
                "trim_whitespace": True,
                "strip_device_signatures": False,
                "template_html": "<p>Master</p>",
                "footer_enabled": True,
                "footer_html": img_html,
            },
        ).status_code
        == 200
    )

    user_csrf = set_auth_session(client, email="alice@use1.example", is_admin=False, is_user=True)
    assert (
        client.post(
            "/api/my-signature",
            headers={"X-CSRF-Token": user_csrf},
            json={"html_content": img_html, "is_disabled": False},
        ).status_code
        == 200
    )
    assert client.get("/api/admin/assets/orphans").status_code == 403
    assert (
        client.post(
            "/api/admin/assets/orphans/cleanup",
            headers={"X-CSRF-Token": user_csrf},
            json={"asset_ids": [orphan_asset["id"]]},
        ).status_code
        == 403
    )

    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    usage_used = client.get(f"/api/assets/{used_asset['id']}/usage").json()
    assert usage_used["domain_template_count"] == 1
    assert usage_used["domain_footer_count"] == 1
    assert usage_used["user_override_count"] == 1
    assert usage_used["total_references"] == 3
    assert usage_used["domain_names"] == ["use1.example", "use2.example"]

    usage_orphan = client.get(f"/api/assets/{orphan_asset['id']}/usage").json()
    assert usage_orphan["total_references"] == 0

    orphans_data = client.get("/api/admin/assets/orphans").json()
    orphan_ids = {item["id"] for item in orphans_data["orphans"]}
    assert orphan_asset["id"] in orphan_ids
    assert used_asset["id"] not in orphan_ids
    assert orphans_data["total_reclaimable_bytes"] > 0

    cleanup_res = client.post(
        "/api/admin/assets/orphans/cleanup",
        headers={"X-CSRF-Token": admin_csrf},
        json={"asset_ids": [used_asset["id"], orphan_asset["id"]]},
    )
    assert cleanup_res.status_code == 200
    cleanup_data = cleanup_res.json()
    assert cleanup_data["deleted_count"] == 1
    assert cleanup_data["skipped_referenced"] == 1
    assert cleanup_data["reclaimed_bytes"] > 0

    assert client.get(f"/api/assets/{orphan_asset['id']}/usage").status_code == 404
    assert client.get(f"/api/assets/{used_asset['id']}/usage").status_code == 200


def test_backup_inspector_does_not_mutate_state(app_client) -> None:
    app, client, settings = app_client
    app.state.rate_limiter.reset()
    settings.env_file_path.write_text("SECRET_KEY=dummy-value-for-test-only\n", encoding="utf-8")

    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    assert client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "snap.example"}).status_code in (200, 201)

    user_csrf = set_auth_session(client, email="alice@snap.example", is_admin=False, is_user=True)
    assert (
        client.post(
            "/api/my-signature",
            headers={"X-CSRF-Token": user_csrf},
            json={"html_content": "<p>Alice</p>", "is_disabled": False},
        ).status_code
        == 200
    )

    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    bak_res = client.post("/api/admin/backups", headers={"X-CSRF-Token": admin_csrf}, json={"trigger": "manual"})
    assert bak_res.status_code == 201
    stored_name = bak_res.json()["filename"]

    enc_res = client.post(
        "/api/admin/backups/export-encrypted",
        headers={"X-CSRF-Token": admin_csrf},
        json={"passphrase": "StrongPassphraseForBackupTest123!", "include_env": True},
    )
    assert enc_res.status_code == 200
    enc_bytes = enc_res.content

    assert client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "post-snap.example"}).status_code in (200, 201)

    insp_stored = client.post(
        "/api/admin/backups/inspect",
        headers={"X-CSRF-Token": admin_csrf},
        data={"stored_filename": stored_name},
    )
    assert insp_stored.status_code == 200
    s_info = insp_stored.json()
    assert s_info["valid"] is True
    assert s_info["encrypted"] is False
    assert s_info["domain_count"] == 1
    assert s_info["override_count"] == 1
    assert s_info["compatible"] is True

    bad_insp = client.post(
        "/api/admin/backups/inspect",
        headers={"X-CSRF-Token": admin_csrf},
        data={"passphrase": "WrongPassphraseValue!"},
        files={"file": ("bak.oswbak.enc", enc_bytes, "application/octet-stream")},
    )
    assert bad_insp.status_code == 400

    ok_insp = client.post(
        "/api/admin/backups/inspect",
        headers={"X-CSRF-Token": admin_csrf},
        data={"passphrase": "StrongPassphraseForBackupTest123!"},
        files={"file": ("bak.oswbak.enc", enc_bytes, "application/octet-stream")},
    )
    assert ok_insp.status_code == 200
    e_info = ok_insp.json()
    assert e_info["valid"] is True
    assert e_info["encrypted"] is True
    assert e_info["has_env"] is True
    assert e_info["domain_count"] == 1

    # Inspecting backups must never mutate live domains.
    live_domains = {d["domain_name"] for d in client.get("/domains/").json()}
    assert {"snap.example", "post-snap.example"} <= live_domains


def test_audit_log_filters_and_csv_json_export_escaping(app_client) -> None:
    _app, client, settings = app_client
    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

    dom_a = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "dom-a.example"}).json()
    client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "dom-b.example"})

    assert (
        client.post(
            "/api/admin/access-control",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "scoped@dom-a.example", "domain_ids": [dom_a["id"]], "signature_emails": []},
        ).status_code
        in (200, 201)
    )

    conn = sqlite3.connect(str(settings.data_dir / "opensigweave.db"))
    try:
        conn.execute(
            "INSERT INTO audit_logs (timestamp, actor_email, action, target, domain_name, details_json) VALUES (?, ?, ?, ?, ?, ?)",
            ("2026-12-06T00:00:00Z", "=HYPERLINK(evil)@dom-a.example", "custom.formula", "+SUM(A1:A2)", "dom-a.example", '{"note":"-bad"}'),
        )
        conn.commit()
    finally:
        conn.close()

    filtered = client.get("/api/admin/audit-logs", params={"action": "custom.formula", "q": "SUM"}).json()
    assert len(filtered) == 1
    assert filtered[0]["action"] == "custom.formula"

    csv_resp = client.get("/api/admin/audit-logs/export", params={"format": "csv", "action": "custom.formula"})
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers.get("content-type", "")
    assert "attachment" in csv_resp.headers.get("content-disposition", "")

    parsed_rows = list(csv.reader(io.StringIO(csv_resp.text)))
    assert parsed_rows[0] == ["id", "timestamp", "actor_email", "action", "domain_name", "target", "details"]
    assert parsed_rows[1][2] == "'=HYPERLINK(evil)@dom-a.example"
    assert parsed_rows[1][5] == "'+SUM(A1:A2)"

    json_resp = client.get("/api/admin/audit-logs/export", params={"format": "json", "domain_name": "dom-a.example"})
    assert json_resp.status_code == 200
    assert "application/json" in json_resp.headers.get("content-type", "")
    json_rows = json.loads(json_resp.text)
    assert len(json_rows) >= 1
    assert all(r["domain_name"] == "dom-a.example" for r in json_rows)

    set_auth_session(client, email="scoped@dom-a.example", is_admin=False, is_user=True)
    scoped_ok = client.get("/api/admin/audit-logs/export", params={"format": "json", "domain_name": "dom-a.example"})
    assert scoped_ok.status_code == 200
    assert all(r["domain_name"] == "dom-a.example" for r in json.loads(scoped_ok.text))
    assert client.get("/api/admin/audit-logs/export", params={"format": "json", "domain_name": "dom-b.example"}).status_code == 403


def test_rate_limiting_returns_429_and_retry_after(app_client) -> None:
    app, client, _settings = app_client
    app.state.rate_limiter.reset()
    try:
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
        bak_res = client.post("/api/admin/backups", headers={"X-CSRF-Token": admin_csrf}, json={"trigger": "manual"})
        assert bak_res.status_code == 201
        bak_name = bak_res.json()["filename"]

        for _ in range(10):
            r = client.post(
                "/api/admin/backups/inspect",
                headers={"X-CSRF-Token": admin_csrf},
                data={"stored_filename": bak_name},
            )
            assert r.status_code == 200

        blocked = client.post(
            "/api/admin/backups/inspect",
            headers={"X-CSRF-Token": admin_csrf},
            data={"stored_filename": bak_name},
        )
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) >= 1
    finally:
        app.state.rate_limiter.reset()


def test_get_running_commit_reads_git_head_without_git_in_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from updates import get_running_commit

    sha_loose = "1234567890abcdef1234567890abcdef12345678"
    sha_packed = "fedcba0987654321fedcba0987654321fedcba09"
    sha_detach = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    monkeypatch.setenv("PATH", "")

    # 1. Loose branch ref
    repo1 = tmp_path / "repo_loose"
    (repo1 / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo1 / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo1 / ".git" / "refs" / "heads" / "main").write_text(sha_loose + "\n", encoding="utf-8")
    s1 = build_test_settings(tmp_path / "s1", build_commit="")
    assert get_running_commit(s1, repo_dir=repo1) == sha_loose

    # 2. Detached HEAD SHA
    repo2 = tmp_path / "repo_detach"
    (repo2 / ".git").mkdir(parents=True)
    (repo2 / ".git" / "HEAD").write_text(sha_detach + "\n", encoding="utf-8")
    assert get_running_commit(s1, repo_dir=repo2) == sha_detach

    # 3. Packed-refs fallback
    repo3 = tmp_path / "repo_packed"
    (repo3 / ".git").mkdir(parents=True)
    (repo3 / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo3 / ".git" / "packed-refs").write_text(
        f"# pack-refs\n{sha_packed} refs/heads/main\n",
        encoding="utf-8",
    )
    assert get_running_commit(s1, repo_dir=repo3) == sha_packed


def test_plus_address_api_settings_and_resolution(tmp_path: Path) -> None:
    settings = build_test_settings(tmp_path)
    app = create_app(settings)

    seen_lookups: list[str] = []

    def ak_handler(request: httpx.Request) -> httpx.Response:
        email = (request.url.params.get("email") or "").lower()
        seen_lookups.append(email)
        if email == "alice@plus.example":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "email": "alice@plus.example",
                            "name": "Alice Doe",
                            "attributes": {"title": "Principal Engineer", "phone": "555-1234"},
                            "groups_obj": [{"name": "signature-users"}],
                        }
                    ]
                },
            )
        return httpx.Response(200, json={"results": []})

    with TestClient(app) as client:
        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(ak_handler))
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

        dom = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "plus.example"}).json()
        assert (
            client.put(
                f"/domains/{dom['id']}",
                headers={"X-CSRF-Token": admin_csrf},
                json={
                    "is_active": True,
                    "allow_overrides": True,
                    "inject_on_replies": True,
                    "trim_whitespace": True,
                    "strip_device_signatures": False,
                    "template_html": "<p>{{ title }} | {{ email }}</p>",
                },
            ).status_code
            == 200
        )

        # Default: plus-address handling is disabled (looks up exact tagged email)
        seen_lookups.clear()
        sig_off = client.get(
            "/api/signature/alice+news@plus.example",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert sig_off.status_code == 200
        assert seen_lookups == ["alice+news@plus.example"]
        assert "Principal Engineer" not in sig_off.json()["html"]
        assert "alice+news@plus.example" in sig_off.json()["html"]

        # Enable plus-address handling with fallback override and base email in {{ email }}
        assert (
            client.put(
                "/api/admin/settings",
                headers={"X-CSRF-Token": admin_csrf},
                json={
                    "domain_admin_audit_log_enabled": True,
                    "upload_max_file_bytes": 1048576,
                    "upload_max_count_per_user": 0,
                    "upload_max_user_total_bytes": 10485760,
                    "upload_max_domain_total_bytes": 52428800,
                    "plus_address_handling_enabled": True,
                    "plus_address_fallback_override": True,
                    "plus_address_preserve_tag_in_email_var": False,
                },
            ).status_code
            == 200
        )

        seen_lookups.clear()
        sig_on = client.get(
            "/api/signature/alice+news@plus.example",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert sig_on.status_code == 200
        assert seen_lookups == ["alice@plus.example"]
        assert "Principal Engineer | alice@plus.example" in sig_on.json()["html"]

        dry = client.post(
            "/api/admin/dry-run",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "alice+news@plus.example", "is_reply": False, "bypass_cache": True},
        )
        assert dry.status_code == 200
        dry_data = dry.json()
        assert dry_data["lookup_email"] == "alice@plus.example"
        assert dry_data["plus_address_applied"] is True

        # Preserve tag in {{ email }} when enabled
        assert (
            client.put(
                "/api/admin/settings",
                headers={"X-CSRF-Token": admin_csrf},
                json={
                    "domain_admin_audit_log_enabled": True,
                    "upload_max_file_bytes": 1048576,
                    "upload_max_count_per_user": 0,
                    "upload_max_user_total_bytes": 10485760,
                    "upload_max_domain_total_bytes": 52428800,
                    "plus_address_handling_enabled": True,
                    "plus_address_fallback_override": True,
                    "plus_address_preserve_tag_in_email_var": True,
                },
            ).status_code
            == 200
        )
        sig_tag = client.get(
            "/api/signature/alice+tag@plus.example",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert sig_tag.status_code == 200
        assert "Principal Engineer | alice+tag@plus.example" in sig_tag.json()["html"]

        # Base override + kill switch honored when fallback enabled, bypassed when fallback disabled
        user_csrf = set_auth_session(client, email="alice@plus.example", is_admin=False, is_user=True)
        assert (
            client.post(
                "/api/my-signature",
                headers={"X-CSRF-Token": user_csrf},
                json={"html_content": "<p>Base Override</p>", "is_disabled": False},
            ).status_code
            == 200
        )
        sig_fallback = client.get(
            "/api/signature/alice+work@plus.example",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert "Base Override" in sig_fallback.json()["html"]

        # Specific +tag override takes precedence over base override
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
        assert (
            client.post(
                "/api/admin/overrides",
                headers={"X-CSRF-Token": admin_csrf},
                json={"user_email": "alice+vip@plus.example", "html_content": "<p>VIP Override</p>", "is_disabled": False},
            ).status_code
            in (200, 201)
        )
        sig_vip = client.get(
            "/api/signature/alice+vip@plus.example",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert "VIP Override" in sig_vip.json()["html"]

        # Turn off fallback_override: non-overridden +work falls back to domain master template
        assert (
            client.put(
                "/api/admin/settings",
                headers={"X-CSRF-Token": admin_csrf},
                json={
                    "domain_admin_audit_log_enabled": True,
                    "upload_max_file_bytes": 1048576,
                    "upload_max_count_per_user": 0,
                    "upload_max_user_total_bytes": 10485760,
                    "upload_max_domain_total_bytes": 52428800,
                    "plus_address_handling_enabled": True,
                    "plus_address_fallback_override": False,
                    "plus_address_preserve_tag_in_email_var": False,
                },
            ).status_code
            == 200
        )
        sig_no_fb = client.get(
            "/api/signature/alice+work@plus.example",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert "Principal Engineer" in sig_no_fb.json()["html"]
        assert "Base Override" not in sig_no_fb.json()["html"]


def test_local_fallback_profiles_and_authentik_auto_deactivation(tmp_path: Path) -> None:
    ak_directory: dict[str, dict[str, Any]] = {
        "delegate@local.example": {
            "email": "delegate@local.example",
            "name": "Delegate Owner",
            "attributes": {"title": "Owner", "phone": "555-0001"},
            "groups_obj": [{"name": "signature-users"}],
        },
        "inak@local.example": {
            "email": "inak@local.example",
            "name": "In Authentik",
            "attributes": {"title": "AK Manager", "phone": "555-0002", "department": "Finance"},
            "groups_obj": [{"name": "signature-users"}],
        },
    }
    fail_mode = {"error_email": ""}

    def ak_handler(request: httpx.Request) -> httpx.Response:
        email = (request.url.params.get("email") or "").lower()
        if fail_mode["error_email"] and email == fail_mode["error_email"]:
            return httpx.Response(500, json={"detail": "Directory temporarily unavailable"})
        rec = ak_directory.get(email)
        return httpx.Response(200, json={"results": [rec] if rec else []})

    settings = build_test_settings(tmp_path)
    app = create_app(settings)

    with TestClient(app) as client:
        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(ak_handler))
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

        dom = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "local.example"}).json()
        assert (
            client.put(
                f"/domains/{dom['id']}",
                headers={"X-CSRF-Token": admin_csrf},
                json={
                    "is_active": True,
                    "allow_overrides": False,
                    "inject_on_replies": True,
                    "trim_whitespace": True,
                    "strip_device_signatures": False,
                    "template_html": "<p>{{ first_name }} {{ last_name }} | {{ title }} | {{ phone }} | {{ department }}</p>",
                    "custom_attributes": [{"key": "department", "authentik_attr": "department", "label": "Department"}],
                },
            ).status_code
            == 200
        )

        assert (
            client.post(
                "/api/admin/access-control",
                headers={"X-CSRF-Token": admin_csrf},
                json={
                    "email": "delegate@local.example",
                    "domain_ids": [],
                    "signature_emails": ["office@local.example", "inak@local.example"],
                },
            ).status_code
            in (200, 201)
        )

        # Unrelated user cannot view or mutate local profile
        stranger_csrf = set_auth_session(client, email="stranger@local.example", is_admin=False, is_user=True)
        assert client.get("/api/local-profile", params={"email": "office@local.example"}).status_code == 403
        assert (
            client.put(
                "/api/local-profile",
                headers={"X-CSRF-Token": stranger_csrf},
                json={"target_email": "office@local.example", "title": "Hacked"},
            ).status_code
            == 403
        )

        # Delegated user checks profile sources across primary, Authentik-backed delegated, and non-Authentik delegated
        del_csrf = set_auth_session(
            client,
            email="delegate@local.example",
            is_admin=False,
            is_user=True,
            name="Delegate Owner",
            attributes={"title": "Owner", "phone": "555-0001"},
        )
        home = client.get("/")
        assert home.status_code == 200
        assert not re.search(r"\bon(?:click|load|error|change|submit)=", home.text, re.IGNORECASE)
        assert "profileBadgeLabel" in home.text

        inak_state = client.get("/api/my-signature", params={"email": "inak@local.example"}).json()
        assert inak_state["can_edit"] is False
        assert inak_state["profile_source"] == "authentik"
        assert inak_state["local_profile_editable"] is False

        office_state = client.get("/api/my-signature", params={"email": "office@local.example"}).json()
        assert office_state["can_edit"] is False  # allow_overrides=False still blocks raw HTML override
        assert office_state["profile_source"] == "local"
        assert office_state["authentik_status"] == "not_found"
        assert office_state["local_profile_editable"] is True

        # Saving local profile works even with allow_overrides=False; also check XSS escaping in rendered template
        save_res = client.put(
            "/api/local-profile",
            headers={"X-CSRF-Token": del_csrf},
            json={
                "target_email": "office@local.example",
                "first_name": "Office",
                "last_name": "Desk",
                "title": "<script>Front</script> Coordinator",
                "phone": "555-9999",
                "custom_attributes": {"department": "Operations", "ignored_extra": "nope"},
            },
        )
        assert save_res.status_code == 200
        saved_state = save_res.json()
        assert saved_state["profile_source"] == "local"
        assert saved_state["has_local_profile"] is True
        assert saved_state["variables"]["first_name"] == "Office"
        assert saved_state["variables"]["last_name"] == "Desk"
        assert saved_state["variables"]["department"] == "Operations"
        assert "&lt;script&gt;Front&lt;/script&gt;" in saved_state["default_template_html"]
        assert "<script>" not in saved_state["default_template_html"]

        # Personal preview & gateway Rspamd API use local fallback values cleanly
        prev = client.post(
            "/api/preview",
            headers={"X-CSRF-Token": del_csrf},
            json={"mode": "personal", "target_email": "office@local.example", "html_content": ""},
        )
        assert prev.status_code == 200
        assert "Operations" in prev.json()["html"]

        gw_local = client.get("/api/signature/office@local.example", headers={"X-Engine-Key": TEST_ENGINE_KEY})
        assert gw_local.status_code == 200
        assert "Office Desk | &lt;script&gt;Front&lt;/script&gt; Coordinator | 555-9999 | Operations" in gw_local.json()["html"]

        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
        dry_local = client.post(
            "/api/admin/dry-run",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "office@local.example", "bypass_cache": True},
        ).json()
        assert dry_local["profile_source"] == "local"
        assert dry_local["has_local_profile"] is True
        assert dry_local["local_profile_inactive"] is False

        # Reject saving local profile for an address that ALREADY exists in Authentik
        del_csrf = set_auth_session(client, email="delegate@local.example", is_admin=False, is_user=True)
        assert (
            client.put(
                "/api/local-profile",
                headers={"X-CSRF-Token": del_csrf},
                json={"target_email": "inak@local.example", "title": "Should Fail"},
            ).status_code
            == 409
        )

        # Simulate office@local.example later being added to Authentik -> auto-deactivates local profile!
        ak_directory["office@local.example"] = {
            "email": "office@local.example",
            "name": "Authentik Office",
            "attributes": {"title": "Authentik Director", "phone": "555-1111", "department": "HQ"},
            "groups_obj": [{"name": "signature-users"}],
        }
        app.state.authentik_client.invalidate("office@local.example")

        gw_ak = client.get("/api/signature/office@local.example", headers={"X-Engine-Key": TEST_ENGINE_KEY})
        assert gw_ak.status_code == 200
        assert "Authentik Director" in gw_ak.json()["html"]
        assert "Coordinator" not in gw_ak.json()["html"]

        ref_ak = client.post(
            "/api/refresh-profile",
            headers={"X-CSRF-Token": del_csrf},
            json={"target_email": "office@local.example"},
        ).json()
        assert ref_ak["profile_source"] == "authentik"
        assert ref_ak["local_profile_editable"] is False
        assert ref_ak["local_profile_inactive"] is True
        assert ref_ak["has_local_profile"] is True

        # Saving while active in Authentik now returns 409; deleting dormant row works cleanly
        assert (
            client.put(
                "/api/local-profile",
                headers={"X-CSRF-Token": del_csrf},
                json={"target_email": "office@local.example", "title": "Blocked"},
            ).status_code
            == 409
        )
        del_local_res = client.delete(
            "/api/local-profile",
            headers={"X-CSRF-Token": del_csrf},
            params={"email": "office@local.example"},
        )
        assert del_local_res.status_code == 200
        assert del_local_res.json()["has_local_profile"] is False

        # Transient Authentik 500 error returns 503 on PUT /api/local-profile and does not report editable local fallback
        fail_mode["error_email"] = "outage@local.example"
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
        assert (
            client.put(
                "/api/local-profile",
                headers={"X-CSRF-Token": admin_csrf},
                json={"target_email": "outage@local.example", "title": "Nope"},
            ).status_code
            == 503
        )
        dry_err = client.post(
            "/api/admin/dry-run",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "outage@local.example", "bypass_cache": True},
        ).json()
        assert dry_err["profile_source"] == "unavailable"


def test_quill_nbsp_template_tokens_sanitize_render_and_dry_run(tmp_path: Path) -> None:
    # 1. sanitize_signature_html normalizes &nbsp; / &#160; / &#xA0; inside {{ ... }} tokens
    # while protecting attributes and table block directives.
    raw_quill = (
        '<p>Best&nbsp;Regards,</p>'
        '<p><a href="mailto:{{&nbsp;email&nbsp;}}">{{&nbsp;first_name&nbsp;}}&nbsp;{{&#160;last_name&#160;}}</a></p>'
        '<p>{{&#xA0;title&#xa0;}}</p>'
        '<p>{{&nbsp;#if&nbsp;phone&nbsp;}}{{&nbsp;phone&nbsp;}}{{&nbsp;else&nbsp;}}No phone{{&nbsp;/if&nbsp;}}</p>'
        '<table>{{&nbsp;#if&nbsp;phone&nbsp;}}<tr><td>{{&nbsp;phone&nbsp;}}</td></tr>{{&nbsp;/if&nbsp;}}</table>'
    )
    sanitized = sanitize_signature_html(raw_quill, preserve_templates=True)
    assert "{{ first_name }}" in sanitized
    assert "{{ last_name }}" in sanitized
    assert "{{ title }}" in sanitized
    assert 'href="mailto:{{ email }}"' in sanitized
    assert "{{ #if phone }}" in sanitized
    assert "{{ else }}" in sanitized
    assert "{{ /if }}" in sanitized
    assert "{{ phone }}" in sanitized
    assert "<table>" in sanitized
    assert "Best&nbsp;Regards," in sanitized or "Best Regards," in sanitized
    assert "{{&nbsp;" not in sanitized
    assert "&#160;" not in sanitized
    assert "&#xA0;" not in sanitized

    # 2. render_template directly compiles un-normalized raw &nbsp; / &#160; / &#xA0; tokens
    raw_unnormalized = (
        "<p><strong>{{&nbsp;first_name&nbsp;}}&nbsp;{{&#160;last_name&#160;}}</strong></p>"
        "<p>{{&#xA0;title&#xa0;}}&nbsp;|&nbsp;{{&nbsp;domain_name&nbsp;}}</p>"
        "{{&nbsp;#if&nbsp;phone&nbsp;}}<p>{{&nbsp;phone&nbsp;}}</p>{{&nbsp;else&nbsp;}}<p>No phone</p>{{&nbsp;/if&nbsp;}}"
        "{{&nbsp;#unless&nbsp;phone&nbsp;}}<p>Email only</p>{{&nbsp;/unless&nbsp;}}"
    )
    rendered_direct = render_template(
        raw_unnormalized,
        {
            "first_name": "Taina",
            "last_name": "Smith",
            "title": "Photographer",
            "domain_name": "quill.example",
            "phone": "",
        },
    )
    assert "Taina" in rendered_direct
    assert "Smith" in rendered_direct
    assert "Photographer" in rendered_direct
    assert "quill.example" in rendered_direct
    assert "No phone" in rendered_direct
    assert "Email only" in rendered_direct
    assert "{{" not in rendered_direct and "}}" not in rendered_direct

    # 3. End-to-end: pre-existing DB row with Quill &nbsp; tokens works cleanly on dry-run and gateway API
    def ak_not_found_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": []})

    settings = build_test_settings(tmp_path)
    app = create_app(settings)

    with TestClient(app) as client:
        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(ak_not_found_handler))
        admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

        dom = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "quill.example"}).json()
        assert (
            client.put(
                f"/domains/{dom['id']}",
                headers={"X-CSRF-Token": admin_csrf},
                json={
                    "is_active": True,
                    "allow_overrides": True,
                    "inject_on_replies": True,
                    "trim_whitespace": True,
                    "strip_device_signatures": False,
                    "template_html": "<p>Initial</p>",
                },
            ).status_code
            == 200
        )

        # Simulate an existing pre-v3.2.1 DB template saved verbatim from Quill with &nbsp; inside tokens
        quill_db_template = (
            "<p>Best&nbsp;Regards,</p><p></p>"
            "<p><strong>{{&nbsp;first_name&nbsp;}}&nbsp;{{&nbsp;last_name&nbsp;}}</strong></p>"
            "<p>{{&nbsp;title&nbsp;}}&nbsp;|&nbsp;{{&nbsp;domain_name&nbsp;}}</p>"
        )
        conn = sqlite3.connect(str(settings.data_dir / "opensigweave.db"))
        try:
            conn.execute("UPDATE domains SET template_html = ? WHERE id = ?", (quill_db_template, dom["id"]))
            conn.commit()
        finally:
            conn.close()

        dry_initial = client.post(
            "/api/admin/dry-run",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "taina@quill.example", "bypass_cache": True},
        )
        assert dry_initial.status_code == 200
        dry_data = dry_initial.json()
        assert dry_data["profile_source"] == "local"
        assert dry_data["authentik_status"] == "not_found"
        assert dry_data["resolved_variables"]["first_name"] == "Taina"
        assert dry_data["resolved_variables"]["domain_name"] == "quill.example"
        assert "Taina" in dry_data["html"]
        assert "quill.example" in dry_data["html"]
        assert "{{" not in dry_data["html"] and "}}" not in dry_data["html"]
        assert "Taina" in dry_data["text"]
        assert "quill.example" in dry_data["text"]
        assert "{{" not in dry_data["text"] and "}}" not in dry_data["text"]

        gw_res = client.get("/api/signature/taina@quill.example", headers={"X-Engine-Key": TEST_ENGINE_KEY})
        assert gw_res.status_code == 200
        gw_data = gw_res.json()
        assert "Taina" in gw_data["html"]
        assert "quill.example" in gw_data["html"]
        assert "{{" not in gw_data["html"] and "}}" not in gw_data["html"]

        # Save local fallback profile and verify all four fields render cleanly in dry-run
        save_local = client.put(
            "/api/local-profile",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "target_email": "taina@quill.example",
                "first_name": "Taina",
                "last_name": "Smith",
                "title": "Photographer",
            },
        )
        assert save_local.status_code == 200

        dry_saved = client.post(
            "/api/admin/dry-run",
            headers={"X-CSRF-Token": admin_csrf},
            json={"email": "taina@quill.example", "bypass_cache": True},
        ).json()
        for expected in ("Taina", "Smith", "Photographer", "quill.example"):
            assert expected in dry_saved["html"]
            assert expected in dry_saved["text"]
        assert "{{" not in dry_saved["html"] and "}}" not in dry_saved["html"]


def test_updater_script_rejects_symlinks_and_reinstalls_requirements_on_rollback(tmp_path: Path) -> None:
    import getpass
    import pwd
    import shutil
    import subprocess
    import sys

    repo_root = Path(__file__).resolve().parent.parent
    raw_script = (repo_root / "scripts" / "opensigweave-update.sh").read_text(encoding="utf-8")

    # Prepare bare origin + app clone
    bare_origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(bare_origin)], check=True)

    seed_repo = tmp_path / "seed"
    subprocess.run(["git", "clone", str(bare_origin), str(seed_repo)], check=True)
    subprocess.run(["git", "-C", str(seed_repo), "config", "user.email", "ci@example.test"], check=True)
    subprocess.run(["git", "-C", str(seed_repo), "config", "user.name", "CI"], check=True)
    subprocess.run(["git", "-C", str(seed_repo), "checkout", "-B", "main"], check=True)

    (seed_repo / "rspamd").mkdir(parents=True)
    (seed_repo / "rspamd" / "opensigweave.lua").write_text("-- lua v1\n", encoding="utf-8")
    (seed_repo / "requirements.txt").write_text("pkg-alpha==1.0.0\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed_repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(seed_repo), "commit", "-m", "v1"], check=True)
    prev_commit = subprocess.check_output(["git", "-C", str(seed_repo), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(seed_repo), "push", "-u", "origin", "main"], check=True)

    (seed_repo / "requirements.txt").write_text("pkg-alpha==2.0.0\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed_repo), "add", "requirements.txt"], check=True)
    subprocess.run(["git", "-C", str(seed_repo), "commit", "-m", "v2"], check=True)
    target_commit = subprocess.check_output(["git", "-C", str(seed_repo), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(seed_repo), "push", "origin", "main"], check=True)

    app_dir = tmp_path / "app"
    subprocess.run(["git", "clone", str(bare_origin), str(app_dir)], check=True)
    subprocess.run(["git", "-C", str(app_dir), "checkout", "-B", "main", prev_commit], check=True)

    venv_bin = app_dir / "venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(sys.executable)

    pip_log = tmp_path / "pip_installs.log"
    pip_script = venv_bin / "pip"
    pip_script.write_text(
        "#!/usr/bin/env bash\n"
        f'cat "${{@: -1}}" >> "{pip_log}"\n'
        f'echo "---" >> "{pip_log}"\n',
        encoding="utf-8",
    )
    pip_script.chmod(0o755)

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "systemctl").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (fake_bin / "systemctl").chmod(0o755)
    (fake_bin / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (fake_bin / "sleep").chmod(0o755)

    data_dir = tmp_path / "data"
    branding_dir = tmp_path / "branding"
    systemd_dir = tmp_path / "systemd"
    data_dir.mkdir()
    branding_dir.mkdir()
    systemd_dir.mkdir()

    conf_file = tmp_path / "updater.conf"
    cur_user = getpass.getuser()
    if cur_user not in {p.pw_name for p in pwd.getpwall()}:
        cur_user = "root"
    conf_file.write_text(
        f'APP_DIR="{app_dir}"\n'
        f'DATA_DIR="{data_dir}"\n'
        f'BRANDING_DIR="{branding_dir}"\n'
        'SERVICE_NAME="opensigweave"\n'
        f'APP_USER="{cur_user}"\n'
        'HEALTH_URL="http://127.0.0.1:9/healthz"\n'
        'AUTO_UPDATE_RSPAMD_LUA="false"\n',
        encoding="utf-8",
    )

    sandbox_script = tmp_path / "opensigweave-update.sandbox.sh"
    patched = (
        raw_script.replace("/etc/opensigweave-updater.conf", str(conf_file))
        .replace("/etc/systemd/system", str(systemd_dir))
    )
    sandbox_script.write_text(patched, encoding="utf-8")
    sandbox_script.chmod(0o755)

    env = dict(os.environ)
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

    # 1. Symlinked update-request.json must be refused without reading or unlinking target
    secret_target = tmp_path / "victim-secret.txt"
    secret_target.write_text('{"channel":"alpha","target_ref":"' + target_commit + '"}\n', encoding="utf-8")
    (data_dir / "update-request.json").symlink_to(secret_target)
    sym_res = subprocess.run(["bash", str(sandbox_script)], env=env, capture_output=True, text=True)
    assert sym_res.returncode == 0
    assert "No regular update request" in sym_res.stdout
    assert secret_target.is_file()
    (data_dir / "update-request.json").unlink()

    # 2. Pre-planted predictable .tmp symlink trap must NOT be followed
    trap_target = tmp_path / "trap.txt"
    trap_target.write_text("UNTOUCHED", encoding="utf-8")
    (data_dir / "update-status.json.tmp").symlink_to(trap_target)

    # 3. Trigger real alpha update with unreachable healthcheck -> must roll back & reinstall v1 requirements
    req_payload = json.dumps({"channel": "alpha", "target_ref": target_commit})
    (data_dir / "update-request.json").write_text(req_payload, encoding="utf-8")

    rb_res = subprocess.run(["bash", str(sandbox_script)], env=env, capture_output=True, text=True)
    assert rb_res.returncode == 1
    assert trap_target.read_text(encoding="utf-8") == "UNTOUCHED"

    final_commit = subprocess.check_output(["git", "-C", str(app_dir), "rev-parse", "HEAD"], text=True).strip()
    assert final_commit == prev_commit
    assert (app_dir / "requirements.txt").read_text(encoding="utf-8") == "pkg-alpha==1.0.0\n"

    pip_history = pip_log.read_text(encoding="utf-8").split("---\n")
    installed_chunks = [c.strip() for c in pip_history if c.strip()]
    assert installed_chunks == ["pkg-alpha==2.0.0", "pkg-alpha==1.0.0"]

    status_obj = json.loads((data_dir / "update-status.json").read_text(encoding="utf-8"))
    assert status_obj["state"] == "rolled_back"


def test_strict_csp_no_unsafe_eval_and_quill_x_ignore(app_client: tuple[Any, TestClient, Settings]) -> None:
    import shutil
    import subprocess
    from html.parser import HTMLParser

    _app, client, _settings = app_client
    set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
    res = client.get("/")
    assert res.status_code == 200

    csp = res.headers.get("content-security-policy", "")
    assert "script-src 'self'" in csp
    assert "'unsafe-eval'" not in csp

    app_js = (Path(__file__).resolve().parent.parent / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "q.root.innerHTML" not in app_js
    assert "sanitizeHtmlForQuill" in app_js

    class _DomCheck(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.inline_events: list[tuple[str, str]] = []
            self.iframe_alpine: list[str] = []
            self.quill_x_ignore: dict[str, bool] = {}
            self.alpine_exprs: list[tuple[str, str, str]] = []
            self.stack: list[dict[str, str | None]] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            adict = dict(attrs)
            in_ignore = ("x-ignore" in adict) or any("x-ignore" in s for s in self.stack)
            if tag not in ("br", "hr", "img", "input", "meta", "link"):
                self.stack.append(adict)
            for k, v in attrs:
                kl = k.lower()
                if kl.startswith("on"):
                    self.inline_events.append((tag, k))
                if tag.lower() == "iframe" and (kl.startswith("x-") or kl.startswith(":") or kl.startswith("@")):
                    self.iframe_alpine.append(k)
                if (kl.startswith("x-") or kl.startswith(":") or kl.startswith("@")) and kl not in ("x-cloak", "x-ignore", "x-transition") and not kl.startswith("x-transition."):
                    self.alpine_exprs.append((tag, kl, v or ""))
            el_id = adict.get("id") or ""
            if el_id.endswith("quill-editor"):
                self.quill_x_ignore[el_id] = in_ignore

        def handle_endtag(self, tag: str) -> None:
            if tag not in ("br", "hr", "img", "input", "meta", "link") and self.stack:
                self.stack.pop()

    parser = _DomCheck()
    parser.feed(res.text)
    assert parser.inline_events == []
    assert parser.iframe_alpine == []
    assert parser.quill_x_ignore == {
        "quill-editor": True,
        "domain-quill-editor": True,
        "footer-quill-editor": True,
        "admin-quill-editor": True,
    }

    node_bin = shutil.which("node")
    if node_bin:
        alpine_bundle = (Path(__file__).resolve().parent.parent / "static" / "vendor" / "alpine.min.js").read_text(encoding="utf-8")
        assert "3.17.6" in alpine_bundle
        assert "CSP Parser Error" in alpine_bundle
        res_syntax = subprocess.run([node_bin, "--check", str(Path(__file__).resolve().parent.parent / "static" / "js" / "app.js")], check=False)
        assert res_syntax.returncode == 0


def test_backup_rejects_unlisted_files_cleans_empty_dirs_and_lazy_manifest(
    app_client: tuple[Any, TestClient, Settings],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backups import _read_manifest_from_file, inspect_backup_archive, restore_backup_archive

    app, client, settings = app_client
    csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

    # Seed pre-restore domain, asset, and branding file on disk
    assert client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "baktest.example"}).status_code == 201
    png_bytes = make_test_png(24, 24)
    up_asset = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("logo.png", png_bytes, "image/png")},
        data={"scope": "global", "visible_to_users": "true"},
    )
    assert up_asset.status_code == 201
    up_logo = client.post(
        "/api/admin/branding/logo",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("brand.png", png_bytes, "image/png")},
    )
    assert up_logo.status_code == 200
    assert (settings.branding_dir / "logo.png").is_file()
    old_asset_file = settings.assets_dir / up_asset.json()["filename"]
    assert old_asset_file.is_file()

    # Create valid baseline backup and download archive bytes
    create_bak_res = client.post("/api/admin/backups", headers={"X-CSRF-Token": csrf}, json={"trigger": "manual"})
    assert create_bak_res.status_code == 201
    bak_filename = create_bak_res.json()["filename"]
    valid_tar_res = client.get(f"/api/admin/backups/{bak_filename}/download")
    assert valid_tar_res.status_code == 200
    valid_bytes = valid_tar_res.content

    # 1. Extra unlisted file in tar archive must be rejected with 400
    tampered_buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(valid_bytes), mode="r:gz") as src_tar:
        with tarfile.open(fileobj=tampered_buf, mode="w:gz") as dst_tar:
            for member in src_tar.getmembers():
                fobj = src_tar.extractfile(member)
                dst_tar.addfile(member, fobj)
            rogue = tarfile.TarInfo(name="assets/0123456789abcdef0123456789abcdef.png")
            rogue_data = b"ROGUEPNG"
            rogue.size = len(rogue_data)
            dst_tar.addfile(rogue, io.BytesIO(rogue_data))

    bad_inspect = client.post(
        "/api/admin/backups/inspect",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("tampered.tar.gz", tampered_buf.getvalue(), "application/gzip")},
    )
    assert bad_inspect.status_code == 400
    assert "unlisted" in bad_inspect.json()["detail"].lower()

    # 2. Duplicate tar member must be rejected
    dup_buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(valid_bytes), mode="r:gz") as src_tar:
        with tarfile.open(fileobj=dup_buf, mode="w:gz") as dst_tar:
            for member in src_tar.getmembers():
                dst_tar.addfile(member, src_tar.extractfile(member))
            manifest_mem = src_tar.getmember("manifest.json")
            dst_tar.addfile(manifest_mem, src_tar.extractfile(manifest_mem))
    with pytest.raises(ValueError, match="[Dd]uplicate"):
        inspect_backup_archive(settings, dup_buf.getvalue())

    # 3. _read_manifest_from_file streams via tar.next() without calling getmember() or scanning trailing entries
    bak_file = tmp_path / "lazy.tar.gz"
    bak_file.write_bytes(tampered_buf.getvalue())
    next_calls = 0
    orig_next = tarfile.TarFile.next

    def _counting_next(self):
        nonlocal next_calls
        next_calls += 1
        return orig_next(self)

    def _forbid_getmember(*_args, **_kwargs):
        raise AssertionError("Eager getmember() must not be called")

    with monkeypatch.context() as mp:
        mp.setattr(tarfile.TarFile, "next", _counting_next)
        mp.setattr(tarfile.TarFile, "getmember", _forbid_getmember)
        manifest_read = _read_manifest_from_file(bak_file)
    assert manifest_read is not None and manifest_read.get("format_version") == 1
    assert next_calls == 2  # TarFile.__init__ reads firstmember + while loop consumes it, never scanning trailing entries

    # 4. Restore backup omitting assets/ and branding/ must remove stale asset & branding files on disk
    no_dirs_buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(valid_bytes), mode="r:gz") as src_tar:
        manifest_raw = src_tar.extractfile("manifest.json").read()
        manifest_obj = json.loads(manifest_raw.decode("utf-8"))
        manifest_obj["files"] = {"opensigweave.db": manifest_obj["files"]["opensigweave.db"]}
        manifest_obj["asset_count"] = 0
        manifest_obj["branding_files"] = []
        new_manifest_bytes = json.dumps(manifest_obj, indent=2, sort_keys=True).encode("utf-8")
        db_bytes = src_tar.extractfile("opensigweave.db").read()

    with tarfile.open(fileobj=no_dirs_buf, mode="w:gz") as dst_tar:
        mi = tarfile.TarInfo("manifest.json")
        mi.size = len(new_manifest_bytes)
        dst_tar.addfile(mi, io.BytesIO(new_manifest_bytes))
        di = tarfile.TarInfo("opensigweave.db")
        di.size = len(db_bytes)
        dst_tar.addfile(di, io.BytesIO(db_bytes))

    # Restore directly with a fresh engine pointing at settings DB
    restore_res = client.post(
        "/api/admin/backups/restore",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("no-dirs.tar.gz", no_dirs_buf.getvalue(), "application/gzip")},
        data={"restore_branding": "true", "restore_env": "false"},
    )
    assert restore_res.status_code == 200
    assert not old_asset_file.exists()
    assert not (settings.branding_dir / "logo.png").exists()


def test_restore_backup_uses_fresh_session_for_audit_and_token_hydration(tmp_path: Path) -> None:
    settings = build_test_settings(tmp_path, authentik_api_token="")
    app = create_app(custom_settings=settings)
    with TestClient(app) as client:
        csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

        # Save Authentik token A and capture backup
        t_a = client.put(
            "/api/admin/settings/authentik-token",
            headers={"X-CSRF-Token": csrf},
            json={"token": "ak-token-from-backup-snapshot"},
        )
        assert t_a.status_code == 200
        assert app.state.authentik_client.effective_token == "ak-token-from-backup-snapshot"

        create_bak = client.post(
            "/api/admin/backups",
            headers={"X-CSRF-Token": csrf},
            json={"trigger": "manual"},
        )
        assert create_bak.status_code == 201
        bak_res = client.get(f"/api/admin/backups/{create_bak.json()['filename']}/download")
        assert bak_res.status_code == 200

        # Overwrite token in DB to B
        t_b = client.put(
            "/api/admin/settings/authentik-token",
            headers={"X-CSRF-Token": csrf},
            json={"token": "ak-token-overwritten-later"},
        )
        assert t_b.status_code == 200
        assert app.state.authentik_client.effective_token == "ak-token-overwritten-later"

        # Restore backup: must close pre-restore session, hydrate token A from NEW DB inode, and log backup.restore in NEW DB
        rest = client.post(
            "/api/admin/backups/restore",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("snapshot.tar.gz", bak_res.content, "application/gzip")},
            data={"restore_branding": "true", "restore_env": "false"},
        )
        assert rest.status_code == 200
        assert app.state.authentik_client.effective_token == "ak-token-from-backup-snapshot"

        audit_res = client.get("/api/admin/audit-logs?action=backup.restore")
        assert audit_res.status_code == 200
        entries = audit_res.json()
        assert any(item["action"] == "backup.restore" and item["target"] == "snapshot.tar.gz" for item in entries)


def test_migration_v3_handles_case_variant_duplicates_without_integrity_error(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy_v2.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.executescript(
            """
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
            CREATE TABLE domains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain_name TEXT UNIQUE NOT NULL,
                is_active BOOLEAN NOT NULL DEFAULT 1,
                allow_overrides BOOLEAN NOT NULL DEFAULT 1,
                inject_on_replies BOOLEAN NOT NULL DEFAULT 0,
                trim_whitespace BOOLEAN NOT NULL DEFAULT 1,
                strip_device_signatures BOOLEAN NOT NULL DEFAULT 0,
                template_html TEXT NOT NULL DEFAULT '',
                footer_enabled BOOLEAN NOT NULL DEFAULT 0,
                footer_html TEXT NOT NULL DEFAULT '',
                custom_attributes_json TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE user_overrides (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_email TEXT UNIQUE NOT NULL,
                html_content TEXT NOT NULL DEFAULT '',
                is_disabled BOOLEAN NOT NULL DEFAULT 0,
                set_by_admin BOOLEAN NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO schema_migrations VALUES (1, 'ensure_v2_columns', '2025-01-01T00:00:00Z');
            INSERT INTO schema_migrations VALUES (2, 'add_footer_custom_attrs_admin_override', '2025-01-01T00:00:00Z');
            INSERT INTO domains (id, domain_name) VALUES (1, 'Example.COM'), (2, 'example.com');
            INSERT INTO domains (id, domain_name) VALUES (3, 'UpperOnly.ORG');
            INSERT INTO user_overrides (id, user_email, is_disabled) VALUES
                (10, 'alice@example.com', 0),
                (11, 'Alice@Example.COM', 1),
                (12, 'Bob@Example.COM', 1),
                (13, 'BOB@example.com', 0);
            """
        )
        conn.commit()
    finally:
        conn.close()

    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    run_migrations(engine)

    with engine.connect() as c:
        doms = {row[0]: row[1] for row in c.execute(DomainDB.__table__.select()).fetchall()} if False else None
        dom_rows = c.exec_driver_sql("SELECT id, domain_name, embed_inline_images FROM domains ORDER BY id").fetchall()
        assert (2, "example.com", 0) in dom_rows
        assert (3, "upperonly.org", 0) in dom_rows

        ov_rows = {row[0]: (row[1], row[2]) for row in c.exec_driver_sql("SELECT id, user_email, is_disabled FROM user_overrides").fetchall()}
        assert ov_rows[10] == ("alice@example.com", 1)
        assert ov_rows[12] == ("bob@example.com", 1)
        max_ver = c.exec_driver_sql("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
        assert max_ver == CURRENT_SCHEMA_VERSION
    engine.dispose()


def test_image_quotas_count_originals_and_edit_endpoint_throttled_and_bounded(
    app_client: tuple[Any, TestClient, Settings],
) -> None:
    app, client, settings = app_client
    admin_csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    assert client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "quota.example"}).status_code == 201
    # Ensure personal quota limit is tight (minimum 64 KB = 65536 bytes)
    q_set = client.put(
        "/api/admin/settings",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "domain_admin_audit_log_enabled": True,
            "upload_max_file_bytes": 65536,
            "upload_max_count_per_user": 10,
            "upload_max_user_total_bytes": 65536,
            "upload_max_domain_total_bytes": 131072,
            "plus_address_handling_enabled": False,
            "plus_address_fallback_override": True,
            "plus_address_preserve_tag_in_email_var": False,
        },
    )
    assert q_set.status_code == 200

    # Generate noisy 90x90 PNG (~24 KB) so active + original (~48 KB) fits inside 65536
    rng_bytes = os.urandom(90 * 90 * 3)
    img = Image.frombytes("RGB", (90, 90), rng_bytes)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    noisy_png = buf.getvalue()

    user_csrf = set_auth_session(client, email="alice@quota.example", is_admin=False, is_user=True)
    up = client.post(
        "/api/assets/personal",
        headers={"X-CSRF-Token": user_csrf},
        files={"file": ("noisy.png", noisy_png, "image/png")},
    )
    assert up.status_code == 201
    asset = up.json()
    asset_id = asset["id"]
    expected_disk = asset["size_bytes"] + asset["original_size_bytes"]

    qs = client.get("/api/assets/quota-status").json()
    assert qs["personal"]["used_bytes"] == expected_disk

    # Nonexistent asset ID must return 404 (not 500)
    r404 = client.post(
        "/api/assets/99999/edit",
        headers={"X-CSRF-Token": user_csrf},
        json={"rotate": 90},
    )
    assert r404.status_code == 404

    # Crop down to tiny 20x20 -> original_size_bytes stays immutable and still counts toward quota
    small_edit = client.post(
        f"/api/assets/{asset_id}/edit",
        headers={"X-CSRF-Token": user_csrf},
        json={"crop": {"x": 0, "y": 0, "w": 20, "h": 20}},
    )
    assert small_edit.status_code == 200
    edited = small_edit.json()
    assert edited["original_size_bytes"] == asset["original_size_bytes"]
    qs_after = client.get("/api/assets/quota-status").json()
    assert qs_after["personal"]["used_bytes"] == edited["size_bytes"] + asset["original_size_bytes"]

    # Upscale to 135x135 (~52 KB <= 65536 file limit, yet orig ~24 KB + ~52 KB > 65536 total limit) -> 413 without modifying disk file
    pre_edit_bytes = (settings.assets_dir / asset["filename"]).read_bytes()
    big_edit = client.post(
        f"/api/assets/{asset_id}/edit",
        headers={"X-CSRF-Token": user_csrf},
        json={"resize_w": 135, "resize_h": 135},
    )
    assert big_edit.status_code == 413
    assert "quota" in big_edit.json()["detail"].lower()
    assert (settings.assets_dir / asset["filename"]).read_bytes() == pre_edit_bytes

    # Rate limit: 30/300s on /edit (already hit limiter 3 times above: r404, small_edit, big_edit -> 27 more allowed, 31st returns 429)
    for _ in range(27):
        ok_r = client.post(
            f"/api/assets/{asset_id}/edit",
            headers={"X-CSRF-Token": user_csrf},
            json={"crop": {"x": 0, "y": 0, "w": 20, "h": 20}},
        )
        assert ok_r.status_code == 200
    throttled = client.post(
        f"/api/assets/{asset_id}/edit",
        headers={"X-CSRF-Token": user_csrf},
        json={"rotate": 90},
    )
    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers


def test_live_authentik_role_revocation_and_webhook_invalidation(tmp_path: Path) -> None:
    ak_state: dict[str, Any] = {
        "mode": "ok",
        "groups": ["signature-admins", "signature-users"],
        "is_active": True,
        "requests": 0,
    }

    async def ak_handler(request: httpx.Request) -> httpx.Response:
        ak_state["requests"] += 1
        if ak_state["mode"] == "connect_error":
            raise httpx.ConnectError("Authentik unreachable", request=request)
        if ak_state["mode"] == "not_found":
            return httpx.Response(200, json={"results": []})
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "email": "admin@example.com",
                        "name": "Admin User",
                        "is_active": ak_state["is_active"],
                        "groups_obj": [{"name": g} for g in ak_state["groups"]],
                        "attributes": {},
                    }
                ]
            },
        )

    settings = build_test_settings(
        tmp_path,
        session_role_revalidate_seconds=60,
        session_role_grace_seconds=300,
        authentik_webhook_secret="wh-secret-top-secret-1234",
    )
    app = create_app(custom_settings=settings)
    with TestClient(app) as client:
        mock_ak = AuthentikClient(settings, client=httpx.AsyncClient(transport=httpx.MockTransport(ak_handler)))
        app.state.authentik_client = mock_ak

        # 1. Wrong webhook secret -> 401
        bad_wh = client.post(
            "/api/webhooks/authentik",
            headers={"Authorization": "Bearer wrong-secret"},
            json={"email": "admin@example.com"},
        )
        assert bad_wh.status_code == 401

        # 2. Fresh verified session serves /domains/ without extra Authentik call
        set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True, roles_verified_at=time.time())
        assert client.get("/domains/").status_code == 200
        assert ak_state["requests"] == 0

        # 3. Webhook invalidates user -> NEXT request immediately revalidates ONCE (updates float timestamp > invalidated_at)
        ak_state["groups"] = ["signature-users"]  # role demoted!
        good_wh = client.post(
            "/api/webhooks/authentik",
            headers={"X-Webhook-Secret": "wh-secret-top-secret-1234"},
            json={"email": "admin@example.com"},
        )
        assert good_wh.status_code == 200
        demoted_res = client.get("/domains/")
        assert demoted_res.status_code == 403
        assert ak_state["requests"] == 1

        # Calling a user endpoint right away must NOT trigger duplicate Authentik lookup in same second
        assert client.get("/api/assets/quota-status").status_code == 200
        assert ak_state["requests"] == 1

        # 4. Deactivated / not_found Authentik user -> 401 and clears session cookie
        ak_state["mode"] = "not_found"
        set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True, roles_verified_at=0)
        assert client.get("/api/assets/quota-status").status_code == 401
        ak_state["mode"] = "ok"
        assert client.get("/api/assets/quota-status").status_code == 401  # session cookie was cleared

        # 5. Authentik outage beyond grace period fails closed on is_admin
        ak_state["mode"] = "connect_error"
        set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True, roles_verified_at=1.0)
        assert client.get("/domains/").status_code == 403


def test_authlib_oidc_client_honors_tls_verify_and_ca_bundle(tmp_path: Path) -> None:
    import ssl

    s_false = build_test_settings(tmp_path / "t_false", authentik_tls_verify_flag=False, authentik_ca_bundle=None)
    assert s_false.build_authentik_httpx_verify() is False
    app_false = create_app(custom_settings=s_false)
    reg_false = app_false.state if False else None
    ak_false = AuthentikClient(s_false)
    assert ak_false._client is not None

    # Verify OAuth client registration captured verify kwarg via create_app
    ca_path = certifi.where()
    s_ca = build_test_settings(tmp_path / "t_ca", authentik_tls_verify_flag=True, authentik_ca_bundle=ca_path)
    ctx_or_flag = s_ca.build_authentik_httpx_verify()
    assert isinstance(ctx_or_flag, ssl.SSLContext)

    # Intercept OAuth.register calls during create_app
    from authlib.integrations.starlette_client import OAuth

    captured: list[dict[str, Any]] = []
    orig_register = OAuth.register

    def _spy_register(self, name, **kwargs):
        captured.append({"name": name, **kwargs})
        return orig_register(self, name, **kwargs)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(OAuth, "register", _spy_register)
        create_app(custom_settings=s_false)
        create_app(custom_settings=s_ca)

    assert len(captured) == 2
    assert captured[0]["client_kwargs"]["verify"] is False
    assert isinstance(captured[1]["client_kwargs"]["verify"], ssl.SSLContext)


def test_nbsp_empty_html_and_quoted_gt_in_open_tag() -> None:
    from security import is_effectively_empty_html

    assert is_effectively_empty_html("") is True
    assert is_effectively_empty_html("<p>&nbsp;&nbsp;</p>") is True
    assert is_effectively_empty_html("<p>&#160;&#xA0;\u00a0</p>") is True
    assert is_effectively_empty_html("<div>&#0160;<br>&#x00A0;</div>") is True
    assert is_effectively_empty_html("<p>Text &#160;</p>") is False

    raw = '<a title="Team A > Team B" href="mailto:{{ email }}">Contact {{ first_name }}</a>'
    cleaned = sanitize_signature_html(raw, preserve_templates=True)
    assert 'title="Team A &gt; Team B"' in cleaned or 'title="Team A > Team B"' in cleaned
    assert 'href="mailto:{{ email }}"' in cleaned
    assert "{{ first_name }}" in cleaned


def test_app_settings_memory_cache_and_invalidation(tmp_path: Path) -> None:
    from database import create_session_factory, get_app_settings, invalidate_app_settings_cache, set_app_settings

    engine = create_db_engine(f"sqlite:///{(tmp_path / 'cache.db').as_posix()}")
    run_migrations(engine)
    invalidate_app_settings_cache(engine)
    session_local = create_session_factory(engine)

    select_count = 0

    def _count_queries(_conn, _cursor, statement, _parameters, _context, _executemany):
        nonlocal select_count
        if "FROM app_settings" in statement:
            select_count += 1

    event.listen(engine, "before_cursor_execute", _count_queries)
    try:
        for _ in range(10):
            with session_local() as db:
                cfg = get_app_settings(db)
                assert isinstance(cfg, dict)
        assert select_count == 1

        with session_local() as db:
            set_app_settings(db, {"app_name": "CachedBrand"})
            db.commit()

        count_before_reread = select_count
        for _ in range(10):
            with session_local() as db:
                cfg2 = get_app_settings(db)
                assert cfg2["app_name"] == "CachedBrand"
        assert select_count == count_before_reread + 1
    finally:
        event.remove(engine, "before_cursor_execute", _count_queries)
        engine.dispose()


def test_cid_inline_images_api_and_domain_toggle(app_client: tuple[Any, TestClient, Settings]) -> None:
    _app, client, settings = app_client
    csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

    dom_res = client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "cid.example"})
    assert dom_res.status_code == 201
    dom_id = dom_res.json()["id"]

    png_bytes = make_test_png(30, 30, (120, 40, 200))
    up = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("company-logo.png", png_bytes, "image/png")},
        data={"scope": "global", "visible_to_users": "true"},
    )
    assert up.status_code == 201
    fn = up.json()["filename"]
    on_disk_bytes = (settings.assets_dir / fn).read_bytes()

    tpl_html = (
        f'<p><img src="http://testserver/assets/{fn}" alt="Logo1">'
        f'<img src="/assets/{fn}" alt="Logo2">'
        f'<img src="https://cdn.external.test/banner.png" alt="Ext"></p>'
    )
    upd = client.put(
        f"/domains/{dom_id}",
        headers={"X-CSRF-Token": csrf},
        json={
            "is_active": True,
            "allow_overrides": True,
            "inject_on_replies": True,
            "trim_whitespace": True,
            "strip_device_signatures": False,
            "template_html": tpl_html,
            "footer_enabled": False,
            "footer_html": "",
            "custom_attributes": [],
            "embed_inline_images": True,
        },
    )
    assert upd.status_code == 200
    assert upd.json()["embed_inline_images"] is True

    # cid=false keeps hosted URLs
    sig_no_cid = client.get("/api/signature/user@cid.example?cid=false", headers={"X-Engine-Key": TEST_ENGINE_KEY})
    assert sig_no_cid.status_code == 200
    no_cid_data = sig_no_cid.json()
    assert no_cid_data["embed_inline_images"] is True
    assert no_cid_data["inline_images"] == []
    assert f"/assets/{fn}" in no_cid_data["html"]

    # cid=true rewrites local assets to cid:osw-... with deduped inline_images while leaving external HTTPS untouched
    sig_cid = client.get("/api/signature/user@cid.example?cid=true", headers={"X-Engine-Key": TEST_ENGINE_KEY})
    assert sig_cid.status_code == 200
    cid_data = sig_cid.json()
    assert len(cid_data["inline_images"]) == 1
    img_item = cid_data["inline_images"][0]
    assert img_item["cid"].startswith("osw-")
    assert img_item["content_type"] == "image/png"
    assert base64.b64decode(img_item["data_base64"]) == on_disk_bytes
    assert f"cid:{img_item['cid']}" in cid_data["html"]
    assert cid_data["html"].count(f"cid:{img_item['cid']}") == 2
    assert "https://cdn.external.test/banner.png" in cid_data["html"]
    assert f"/assets/{fn}" not in cid_data["html"]

    # Turning off embed_inline_images restores hosted URLs even with ?cid=true
    upd_off = client.put(
        f"/domains/{dom_id}",
        headers={"X-CSRF-Token": csrf},
        json={
            "is_active": True,
            "allow_overrides": True,
            "inject_on_replies": True,
            "trim_whitespace": True,
            "strip_device_signatures": False,
            "template_html": tpl_html,
            "footer_enabled": False,
            "footer_html": "",
            "custom_attributes": [],
            "embed_inline_images": False,
        },
    )
    assert upd_off.status_code == 200
    sig_off = client.get("/api/signature/user@cid.example?cid=true", headers={"X-Engine-Key": TEST_ENGINE_KEY}).json()
    assert sig_off["embed_inline_images"] is False
    assert sig_off["inline_images"] == []
    assert f"/assets/{fn}" in sig_off["html"]


def test_template_linter_catches_unclosed_blocks_and_unknown_attributes(app_client: tuple[Any, TestClient, Settings]) -> None:
    from templating import lint_template_html

    _app, client, _settings = app_client
    csrf = set_auth_session(client, email="admin@lint.example", is_admin=True, is_user=True)

    # Unclosed {{#if}}
    rep_unclosed = lint_template_html("<p>{{#if phone}}{{ phone }}</p>")
    assert rep_unclosed["has_errors"] is True
    assert any(err["code"] == "unclosed_block" for err in rep_unclosed["errors"])

    # Mismatched closing tag
    rep_mismatch = lint_template_html("<p>{{#if phone}}hi{{/unless}}</p>")
    assert rep_mismatch["has_errors"] is True
    assert any(err["code"] == "mismatched_close" for err in rep_mismatch["errors"])

    # Duplicate {{else}}
    rep_else = lint_template_html("{{#if phone}}a{{else}}b{{else}}c{{/if}}")
    assert rep_else["has_errors"] is True
    assert any(err["code"] == "duplicate_else" for err in rep_else["errors"])

    # Unknown variable warning
    rep_var = lint_template_html("<p>{{ first_name }} {{ unknown_attr }}</p>", allowed_custom_keys=["department"])
    assert rep_var["has_errors"] is False
    assert rep_var["has_warnings"] is True
    assert any(w["code"] == "unknown_attribute" and "unknown_attr" in w["token"] for w in rep_var["warnings"])

    # HTTP /api/lint-template endpoint
    clean_res = client.post(
        "/api/lint-template",
        headers={"X-CSRF-Token": csrf},
        json={
            "template_html": "<p>{{#if phone}}{{ phone }}{{/if}} {{ department }}</p>",
            "footer_enabled": True,
            "footer_html": "<p>{{ email }} {{#if unknown_foot}}x",
            "custom_attributes": [{"key": "department", "authentik_attr": "dept", "label": "Department"}],
        },
    )
    assert clean_res.status_code == 200
    body = clean_res.json()
    assert body["ok"] is False
    assert body["has_errors"] is True
    assert any(e["section"] == "footer" and e["code"] == "unclosed_block" for e in body["errors"])
    assert any(w["section"] == "footer" and w["code"] == "unknown_attribute" for w in body["warnings"])


def test_uncommitted_app_settings_never_poison_cache(tmp_path: Path) -> None:
    from database import create_session_factory, get_app_settings, invalidate_app_settings_cache, set_app_settings

    engine = create_db_engine(f"sqlite:///{(tmp_path / 'tx_cache.db').as_posix()}")
    run_migrations(engine)
    invalidate_app_settings_cache(engine)
    session_local = create_session_factory(engine)

    with session_local() as db1:
        assert get_app_settings(db1)["update_channel"] == "stable"
        set_app_settings(db1, {"update_channel": "alpha"})

        # A second concurrent session before commit MUST NOT see uncommitted changes via shared cache
        with session_local() as db2:
            assert get_app_settings(db2)["update_channel"] == "stable"

        db1.rollback()

    with session_local() as db3:
        assert get_app_settings(db3)["update_channel"] == "stable"
    engine.dispose()


def test_deleted_authentik_user_evicted_from_stale_cache_and_persisted_invalidation(tmp_path: Path) -> None:
    ak_state: dict[str, Any] = {"mode": "live"}

    async def handler(request: httpx.Request) -> httpx.Response:
        if ak_state["mode"] == "error":
            raise httpx.ConnectError("transient outage", request=request)
        if ak_state["mode"] == "not_found":
            return httpx.Response(200, json={"results": []})
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "email": "ghost@example.com",
                        "name": "Ghost User",
                        "is_active": True,
                        "groups_obj": [{"name": "signature-admins"}, {"name": "signature-users"}],
                        "attributes": {},
                    }
                ]
            },
        )

    settings = build_test_settings(
        tmp_path,
        session_role_revalidate_seconds=3600,
        authentik_webhook_secret="wh-persist-secret-1234",
    )
    app = create_app(custom_settings=settings)
    with TestClient(app) as client:
        mock_ak = AuthentikClient(settings, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        app.state.authentik_client = mock_ak

        # 1. Populate _stale_cache via dry-run lookup
        set_auth_session(client, email="ghost@example.com", is_admin=True, is_user=True)
        dry = client.post("/api/admin/dry-run", headers={"X-CSRF-Token": "csrf-test-token-123"}, json={"email": "ghost@example.com"})
        assert dry.status_code == 200
        assert "ghost@example.com" in mock_ak._stale_cache

        # 2. Live not_found evicts user from _stale_cache so subsequent outage does NOT resurrect them
        ak_state["mode"] = "not_found"
        dry_nf = client.post(
            "/api/admin/dry-run",
            headers={"X-CSRF-Token": "csrf-test-token-123"},
            json={"email": "ghost@example.com", "bypass_cache": True},
        )
        assert dry_nf.status_code == 200
        assert "ghost@example.com" not in mock_ak._stale_cache

        ak_state["mode"] = "error"
        set_auth_session(client, email="ghost@example.com", is_admin=True, is_user=True, roles_verified_at=0)
        assert client.get("/domains/").status_code == 403

        # 3. Webhook clear_all persists roles_invalidated_at in AppSettingDB even for a fresh worker/AuthentikClient
        ak_state["mode"] = "live"
        set_auth_session(client, email="ghost@example.com", is_admin=True, is_user=True, roles_verified_at=time.time())
        wh = client.post(
            "/api/webhooks/authentik",
            headers={"Authorization": "Bearer wh-persist-secret-1234"},
            json={"clear_all": True},
        )
        assert wh.status_code == 200

        # Replace AuthentikClient with brand-new instance simulating another worker with zero in-memory invalidations
        fresh_ak = AuthentikClient(settings, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        app.state.authentik_client = fresh_ak
        ak_state["mode"] = "not_found"
        assert client.get("/domains/").status_code == 401


def test_linter_isolates_unclosed_mustache_and_cid_diagnostics_and_url_guard(tmp_path: Path) -> None:
    from templating import extract_and_rewrite_cid_images, lint_template_html

    # 1. Unclosed {{ must NOT swallow subsequent valid {{ email }} token
    rep = lint_template_html("<p>{{#if phone</p><p>{{ email }} {{ unknown_custom }}</p>")
    assert rep["has_errors"] is True
    assert any(e["code"] == "malformed_tag" for e in rep["errors"])
    assert any(w["code"] == "unknown_attribute" and w["key"] == "unknown_custom" for w in rep["warnings"])

    # 2. Cross-host URL guard when app_base_url is blank + skipped_out diagnostics
    assets_dir = tmp_path / "assets"
    assets_dir.mkdir()
    small_name = "0123456789abcdef0123456789abcdef.png"
    large_name = "fedcba9876543210fedcba9876543210.png"
    (assets_dir / small_name).write_bytes(make_test_png(16, 16))
    (assets_dir / large_name).write_bytes(b"\x89PNG\r\n\x1a\n" + (b"A" * 600_000))

    html_in = (
        f'<img src="https://evil-thirdparty.example/assets/{small_name}">'
        f'<img src="/assets/{small_name}">'
        f'<img src="/assets/{large_name}">'
    )
    skipped: list[dict[str, Any]] = []
    out_html, cids = extract_and_rewrite_cid_images(html_in, assets_dir, app_base_url="", skipped_out=skipped)
    # Cross-host URL untouched when app_base_url="", relative small rewritten once, relative large skipped
    assert f"https://evil-thirdparty.example/assets/{small_name}" in out_html
    assert len(cids) == 1 and cids[0]["filename"] == small_name
    assert len(skipped) == 1
    assert skipped[0]["filename"] == large_name
    assert skipped[0]["reason"] == "exceeds_per_image_limit"

    # Dry-run endpoint exposes skipped_cid_images to admins
    settings = build_test_settings(tmp_path / "app")
    app = create_app(custom_settings=settings)
    with TestClient(app) as client:
        csrf = set_auth_session(client, email="admin@cidwarn.example", is_admin=True, is_user=True)
        dom = client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "cidwarn.example"}).json()
        big_img_name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png"
        settings.assets_dir.mkdir(parents=True, exist_ok=True)
        (settings.assets_dir / big_img_name).write_bytes(b"\x89PNG\r\n\x1a\n" + b"Z" * 600_000)
        client.put(
            f"/domains/{dom['id']}",
            headers={"X-CSRF-Token": csrf},
            json={
                "is_active": True,
                "allow_overrides": True,
                "inject_on_replies": False,
                "trim_whitespace": True,
                "strip_device_signatures": False,
                "template_html": f'<p><img src="/assets/{big_img_name}"></p>',
                "footer_enabled": False,
                "footer_html": "",
                "custom_attributes": [],
                "embed_inline_images": True,
            },
        )
        dry_res = client.post("/api/admin/dry-run", headers={"X-CSRF-Token": csrf}, json={"email": "u@cidwarn.example"})
        assert dry_res.status_code == 200
        dry_data = dry_res.json()
        assert dry_data["inline_images_count"] == 0
        assert len(dry_data["skipped_cid_images"]) == 1
        assert dry_data["skipped_cid_images"][0]["filename"] == big_img_name
        assert dry_data["skipped_cid_images"][0]["reason"] == "exceeds_per_image_limit"


def test_rate_limiter_evicts_expired_keys_and_respects_max_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    import security as sec_mod
    from security import SlidingWindowRateLimiter

    fake_now = [100.0]
    monkeypatch.setattr(sec_mod.time, "monotonic", lambda: fake_now[0])

    limiter = SlidingWindowRateLimiter(max_keys=5)
    for i in range(5):
        allowed, _ = limiter.check(f"ip:{i}", 5, 10)
        assert allowed is True
    assert len(limiter._events) == 5

    # 6th key while all 5 active still evicts oldest and enforces cap
    allowed6, _ = limiter.check("ip:5", 5, 10)
    assert allowed6 is True
    assert len(limiter._events) == 5

    # Advance past window and insert new key -> sweeps expired keys cleanly
    fake_now[0] += 20.0
    assert limiter.check("ip:fresh", 5, 10)[0] is True
    assert list(limiter._events.keys()) == ["ip:fresh"]


def test_animated_gif_edit_rejected_sub_mb_formatting_and_file_mode(
    app_client: tuple[Any, TestClient, Settings],
) -> None:
    from security import format_byte_limit, validate_image_bytes

    assert format_byte_limit(65536) == "64 KB"
    assert format_byte_limit(1_048_576) == "1 MB"
    with pytest.raises(ValueError, match="64 KB"):
        validate_image_bytes(b"\x89PNG\r\n\x1a\n" + b"x" * 70_000, 65536)

    # Build a minimal 2-frame animated GIF in memory
    f1 = Image.new("RGB", (12, 12), (255, 0, 0))
    f2 = Image.new("RGB", (12, 12), (0, 255, 0))
    gif_buf = io.BytesIO()
    f1.save(gif_buf, format="GIF", save_all=True, append_images=[f2], duration=100, loop=0)
    anim_bytes = gif_buf.getvalue()

    _app, client, settings = app_client
    csrf = set_auth_session(client, email="admin@gif.example", is_admin=True, is_user=True)
    up = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("spin.gif", anim_bytes, "image/gif")},
        data={"scope": "global", "visible_to_users": "true"},
    )
    assert up.status_code == 201
    asset = up.json()
    assert asset["is_animated"] is True

    # Uploaded active file has clean 0o644 permissions
    mode = (settings.assets_dir / asset["filename"]).stat().st_mode & 0o777
    assert mode == 0o644

    # Attempting to edit an animated GIF fails cleanly with 400 rather than silently stripping animation
    edit_res = client.post(f"/api/assets/{asset['id']}/edit", headers={"X-CSRF-Token": csrf}, json={"rotate": 90})
    assert edit_res.status_code == 400
    assert "animated" in edit_res.json()["detail"].lower()


def test_domain_delete_cleans_revisions_local_profiles_and_v7_override_index(
    app_client: tuple[Any, TestClient, Settings],
) -> None:
    app, client, _settings = app_client
    csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)

    dom = client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "cleanup.example"}).json()
    dom_id = dom["id"]
    client.post(
        "/api/admin/overrides",
        headers={"X-CSRF-Token": csrf},
        json={"user_email": "alice@cleanup.example", "html_content": "<p>Hi</p>", "domain_name": "cleanup.example"},
    )

    with app.state.session_local() as db:
        ov_row = db.query(UserOverrideDB).filter(UserOverrideDB.user_email == "alice@cleanup.example").first()
        assert ov_row is not None and ov_row.domain_name == "cleanup.example"
        from database import LocalProfileDB, TemplateRevisionDB

        db.add(LocalProfileDB(email="info@cleanup.example", first_name="Info"))
        db.commit()
        assert db.query(TemplateRevisionDB).filter(TemplateRevisionDB.domain_id == dom_id).count() >= 1

    ov_list = client.get("/api/admin/overrides/cleanup.example")
    assert ov_list.status_code == 200
    assert len(ov_list.json()) == 1

    del_res = client.delete(f"/domains/{dom_id}", headers={"X-CSRF-Token": csrf})
    assert del_res.status_code == 200

    with app.state.session_local() as db:
        from database import LocalProfileDB, TemplateRevisionDB

        assert db.query(UserOverrideDB).filter(UserOverrideDB.domain_name == "cleanup.example").count() == 0
        assert db.query(TemplateRevisionDB).filter(TemplateRevisionDB.domain_id == dom_id).count() == 0
        assert db.query(LocalProfileDB).filter(LocalProfileDB.email == "info@cleanup.example").count() == 0


def test_asset_etag_returns_304_not_modified(app_client: tuple[Any, TestClient, Settings]) -> None:
    _app, client, _settings = app_client
    csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
    up = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("tag.png", make_test_png(20, 20), "image/png")},
        data={"scope": "global", "visible_to_users": "true"},
    )
    assert up.status_code == 201
    fn = up.json()["filename"]

    first = client.get(f"/assets/{fn}")
    assert first.status_code == 200
    etag = first.headers["etag"]

    second = client.get(f"/assets/{fn}", headers={"If-None-Match": etag})
    assert second.status_code == 304
    assert second.content == b""


def test_audit_log_retention_pruning_and_scheduler_tick(tmp_path: Path) -> None:
    from database import AuditLogDB, create_session_factory, set_app_settings

    settings = build_test_settings(tmp_path)
    app = create_app(custom_settings=settings)
    with TestClient(app) as client:
        csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
        set_ret = client.put(
            "/api/admin/settings",
            headers={"X-CSRF-Token": csrf},
            json={
                "domain_admin_audit_log_enabled": True,
                "upload_max_file_bytes": 1_048_576,
                "upload_max_count_per_user": 0,
                "upload_max_user_total_bytes": 10_485_760,
                "upload_max_domain_total_bytes": 52_428_800,
                "audit_log_retention_days": 30,
            },
        )
        assert set_ret.status_code == 200
        assert set_ret.json()["audit_log_retention_days"] == 30

        with app.state.session_local() as db:
            db.add(AuditLogDB(timestamp="2020-01-01T00:00:00Z", actor_email="old@example.com", action="old.event", target="x"))
            db.add(AuditLogDB(timestamp="2099-01-01T00:00:00Z", actor_email="new@example.com", action="new.event", target="y"))
            db.commit()

        run_scheduled_backup_tick(settings, app.state.engine)

        with app.state.session_local() as db:
            actions = {r.action for r in db.query(AuditLogDB).all()}
            assert "old.event" not in actions
            assert "new.event" in actions


def test_streaming_encrypted_backup_export_and_file_restore(tmp_path: Path) -> None:
    settings = build_test_settings(tmp_path)
    app = create_app(custom_settings=settings)
    with TestClient(app) as client:
        csrf = set_auth_session(client, email="global@example.com", is_admin=True, is_user=True)
        assert client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "stream.example"}).status_code == 201

        exp = client.post(
            "/api/admin/backups/export-encrypted",
            headers={"X-CSRF-Token": csrf},
            json={"passphrase": "strong-passphrase-1234", "include_env": False},
        )
        assert exp.status_code == 200
        enc_blob = exp.content
        assert enc_blob.startswith(b"OSWENC1\n")

        # Delete domain then inspect & restore streamed encrypted file
        doms = client.get("/domains/").json()
        assert client.delete(f"/domains/{doms[0]['id']}", headers={"X-CSRF-Token": csrf}).status_code == 200
        assert client.get("/domains/").json() == []

        insp = client.post(
            "/api/admin/backups/inspect",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("exp.oswbak.enc", enc_blob, "application/octet-stream")},
            data={"passphrase": "strong-passphrase-1234"},
        )
        assert insp.status_code == 200
        assert insp.json()["encrypted"] is True
        assert insp.json()["domain_count"] == 1

        rest = client.post(
            "/api/admin/backups/restore",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("exp.oswbak.enc", enc_blob, "application/octet-stream")},
            data={"passphrase": "strong-passphrase-1234", "restore_branding": "true", "restore_env": "false"},
        )
        assert rest.status_code == 200
        assert len(client.get("/domains/").json()) == 1


def test_authentik_webhook_handles_null_or_non_dict_context_model(tmp_path: Path) -> None:
    settings = build_test_settings(tmp_path, authentik_webhook_secret="wh-secret-null-model")
    app = create_app(custom_settings=settings)
    with TestClient(app) as client:
        for bad_payload in (
            {"email": "user@example.com", "context": {"model": None}},
            {"email": "user@example.com", "context": {"model": "not-a-dict"}},
            {"email": "user@example.com", "context": None, "model_name": None},
        ):
            res = client.post(
                "/api/webhooks/authentik",
                headers={"X-Webhook-Secret": "wh-secret-null-model"},
                json=bad_payload,
            )
            assert res.status_code == 200
            body = res.json()
            assert body["status"] == "ok"
            assert body["invalidated_emails"] == ["user@example.com"]
            assert body["cleared_all"] is False


def test_lint_template_authorizes_domain_attribute_access(tmp_path: Path) -> None:
    settings = build_test_settings(tmp_path)
    app = create_app(custom_settings=settings)
    with TestClient(app) as client:
        admin_csrf = set_auth_session(client, email="global@alpha.example", is_admin=True, is_user=True)

        d_alpha = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "alpha.example"}).json()
        d_beta = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "beta.example"}).json()
        client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "delegated.example"})

        for dom_id, key in ((d_alpha["id"], "dept_alpha"), (d_beta["id"], "secret_beta")):
            upd = client.put(
                f"/domains/{dom_id}",
                headers={"X-CSRF-Token": admin_csrf},
                json={
                    "is_active": True,
                    "allow_overrides": True,
                    "inject_on_replies": True,
                    "trim_whitespace": True,
                    "strip_device_signatures": False,
                    "template_html": "<p>{{ first_name }}</p>",
                    "footer_enabled": False,
                    "footer_html": "",
                    "custom_attributes": [{"key": key, "authentik_attr": key, "label": key}],
                },
            )
            assert upd.status_code == 200

        # Grant delegated signature on delegated.example to user@alpha.example, and scoped domain admin on alpha.example
        assert (
            client.post(
                "/api/admin/access-control",
                headers={"X-CSRF-Token": admin_csrf},
                json={"email": "user@alpha.example", "domain_ids": [], "signature_emails": ["alias@delegated.example"]},
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/api/admin/access-control",
                headers={"X-CSRF-Token": admin_csrf},
                json={"email": "scoped@alpha.example", "domain_ids": [d_alpha["id"]], "signature_emails": []},
            ).status_code
            == 201
        )

        # Non-admin portal user: allowed on own + delegated domain, blocked on unauthorized/unregistered domains
        user_csrf = set_auth_session(client, email="user@alpha.example", is_admin=False, is_user=True)
        own_ok = client.post(
            "/api/lint-template",
            headers={"X-CSRF-Token": user_csrf},
            json={"template_html": "{{ dept_alpha }}", "domain_name": "alpha.example"},
        )
        assert own_ok.status_code == 200
        assert own_ok.json()["warnings"] == []

        del_ok = client.post(
            "/api/lint-template",
            headers={"X-CSRF-Token": user_csrf},
            json={"template_html": "{{ first_name }}", "domain_name": "delegated.example"},
        )
        assert del_ok.status_code == 200

        for forbidden_domain in ("beta.example", "unregistered-probe.example"):
            blocked = client.post(
                "/api/lint-template",
                headers={"X-CSRF-Token": user_csrf},
                json={"template_html": "{{ secret_beta }}", "domain_name": forbidden_domain},
            )
            assert blocked.status_code == 403

        # Scoped domain admin: allowed on alpha.example, blocked on beta.example (with or without custom_attributes)
        scoped_csrf = set_auth_session(client, email="scoped@alpha.example", is_admin=False, is_user=True)
        assert (
            client.post(
                "/api/lint-template",
                headers={"X-CSRF-Token": scoped_csrf},
                json={"template_html": "{{ dept_alpha }}", "domain_name": "alpha.example"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/lint-template",
                headers={"X-CSRF-Token": scoped_csrf},
                json={"template_html": "{{ secret_beta }}", "domain_name": "beta.example"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/lint-template",
                headers={"X-CSRF-Token": scoped_csrf},
                json={"template_html": "{{ secret_beta }}", "domain_name": "beta.example", "custom_attributes": []},
            ).status_code
            == 403
        )

        # Global admin can lint any domain
        admin_csrf = set_auth_session(client, email="global@alpha.example", is_admin=True, is_user=True)
        g_ok = client.post(
            "/api/lint-template",
            headers={"X-CSRF-Token": admin_csrf},
            json={"template_html": "{{ secret_beta }}", "domain_name": "beta.example"},
        )
        assert g_ok.status_code == 200
        assert g_ok.json()["warnings"] == []


def test_reverse_proxy_origin_cid_oobe_and_admin_diagnostics(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from main import _resolve_forwarded_allow_ips
    from templating import extract_and_rewrite_cid_images, lint_template_html

    # 1. Duplicate lint messages exist in engine output, while template HTML no longer keys by err.message/warn.message
    dup_rep = lint_template_html("<p>{{#if phone}}a {{#if phone}}b</p>")
    assert len(dup_rep["errors"]) == 2
    assert dup_rep["errors"][0]["message"] == dup_rep["errors"][1]["message"]
    tpl_src = Path("templates/index.html").read_text(encoding="utf-8")
    assert ':key="err.message"' not in tpl_src
    assert ':key="warn.message"' not in tpl_src

    # 2. Case-variant and default-port APP_BASE_URL normalization in Origin/CSRF & CID rewriting
    assets_dir = tmp_path / "cid_assets"
    assets_dir.mkdir()
    fname = "0123456789abcdef0123456789abcdef.png"
    (assets_dir / fname).write_bytes(make_test_png(16, 16))
    rewritten, cids = extract_and_rewrite_cid_images(
        f'<img src="https://sig.example.com/assets/{fname}">',
        assets_dir,
        app_base_url="https://Sig.Example.COM:443",
    )
    assert len(cids) == 1
    assert f"cid:{cids[0]['cid']}" in rewritten

    settings_norm = build_test_settings(tmp_path / "norm", app_base_url="https://Sig.Example.COM:443")
    with TestClient(create_app(custom_settings=settings_norm)) as client_norm:
        csrf = set_auth_session(client_norm, email="admin@example.com", is_admin=True, is_user=True)
        assert (
            client_norm.post(
                "/api/lint-template",
                headers={"X-CSRF-Token": csrf, "Origin": "https://sig.example.com"},
                json={"template_html": "<p>ok</p>"},
            ).status_code
            == 200
        )
        for bad_origin in ("https://evil.example", "null"):
            assert (
                client_norm.post(
                    "/api/lint-template",
                    headers={"X-CSRF-Token": csrf, "Origin": bad_origin},
                    json={"template_html": "<p>ok</p>"},
                ).status_code
                == 403
            )

    # Schemeless APP_BASE_URL falls back cleanly to request host instead of breaking CSRF/URLs
    settings_bad_url = build_test_settings(tmp_path / "bad_url", app_base_url="sig.example.com")
    with TestClient(create_app(custom_settings=settings_bad_url)) as client_bad:
        csrf = set_auth_session(client_bad, email="admin@example.com", is_admin=True, is_user=True)
        assert (
            client_bad.post(
                "/api/lint-template",
                headers={"X-CSRF-Token": csrf, "Origin": "http://testserver"},
                json={"template_html": "<p>ok</p>"},
            ).status_code
            == 200
        )

    # 3. OOBE /login when OIDC is unconfigured gives clear setup page without retry loop
    settings_oobe = build_test_settings(tmp_path / "oobe", authentik_url="", client_id="", client_secret="")
    with TestClient(create_app(custom_settings=settings_oobe)) as client_oobe:
        res_login = client_oobe.get("/login")
        assert res_login.status_code == 503
        assert "SSO Setup Required" in res_login.text
        assert "AUTHENTIK_URL" in res_login.text
        assert "Sign in again" not in res_login.text

    # 4. Admin reverse-proxy diagnostics surface untrusted X-Forwarded-Proto, host mismatch, and http+https_only
    monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
    settings_diag = build_test_settings(
        tmp_path / "diag",
        deploy_mode="docker",
        app_base_url="http://mismatch.example",
        session_https_only=True,
    )
    with TestClient(create_app(custom_settings=settings_diag)) as client_diag:
        # TestClient sends http://testserver; session_https_only=True only sets Secure on cookies,
        # TestClient still forwards cookies over http when explicitly set or via helper:
        set_auth_session(client_diag, email="admin@example.com", is_admin=True, is_user=True)
        res_settings = client_diag.get(
            "/api/admin/settings",
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.9"},
        )
        assert res_settings.status_code == 200
        rp = res_settings.json()["reverse_proxy"]
        assert rp["proxy_headers_trusted"] is False
        assert rp["oidc_redirect_uri"] == "http://mismatch.example/auth"
        joined = " | ".join(rp["warnings"])
        assert "X-Forwarded-Proto=https" in joined
        assert "SESSION_HTTPS_ONLY=true" in joined
        assert "does not match the current request host" in joined

    # 5. _resolve_forwarded_allow_ips CLI/env/default precedence and multi-hop XFF tolerance
    assert _resolve_forwarded_allow_ips(["--proxy-headers", '--forwarded-allow-ips="10.10.10.217,127.0.0.1"']) == (
        "10.10.10.217,127.0.0.1",
        "cli",
    )
    assert _resolve_forwarded_allow_ips(["--forwarded-allow-ips", "10.0.0.1"]) == ("10.0.0.1", "cli")
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "172.16.0.0/12")
    assert _resolve_forwarded_allow_ips([]) == ("172.16.0.0/12", "env")
    monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
    assert _resolve_forwarded_allow_ips([]) == ("127.0.0.1", "default")

    monkeypatch.setattr("main.sys.argv", ["uvicorn", "main:app", "--proxy-headers", "--forwarded-allow-ips=10.10.10.217,127.0.0.1"])
    settings_cli = build_test_settings(tmp_path / "cli_diag", app_base_url="http://testserver", session_https_only=False)
    with TestClient(create_app(custom_settings=settings_cli), client=("10.10.10.5", 50000)) as client_cli:
        set_auth_session(client_cli, email="admin@example.com", is_admin=True, is_user=True)
        res_cli = client_cli.get(
            "/api/admin/settings",
            headers={"X-Forwarded-For": "203.0.113.9, 10.10.10.5"},
        )
        assert res_cli.status_code == 200
        rp_cli = res_cli.json()["reverse_proxy"]
        assert rp_cli["forwarded_allow_ips"] == "10.10.10.217,127.0.0.1"
        assert rp_cli["forwarded_allow_ips_source"] == "cli"
        assert rp_cli["forwarded_allow_ips_configured"] is True
        assert rp_cli["proxy_headers_trusted"] is True
        assert rp_cli["warnings"] == []
