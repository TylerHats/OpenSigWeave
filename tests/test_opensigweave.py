"""Comprehensive security, RBAC, asset editor, backup, update, migration, and UI test suite."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import tarfile
from base64 import b64encode
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from PIL import Image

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
