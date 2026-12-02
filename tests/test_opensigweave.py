"""Comprehensive security, templating, migration, and feature test suite for OpenSigWeave."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from base64 import b64encode
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner

TEST_SECRET_KEY = "test-secret-key-at-least-32-characters-long-1234"
TEST_ENGINE_KEY = "test-engine-api-key-super-secret-value"

# Ensure module-level import of main.py succeeds under pytest.
os.environ.setdefault("SECRET_KEY", TEST_SECRET_KEY)
os.environ.setdefault("ENGINE_API_KEY", TEST_ENGINE_KEY)

from authentik import AuthentikClient
from config import Settings, get_settings
from database import DomainDB, UserOverrideDB, create_db_engine
from main import create_app
from migrations import run_migrations
from security import sanitize_signature_html
from templating import html_to_plain_text, render_template


def make_session_cookie(payload: dict[str, Any], secret_key: str = TEST_SECRET_KEY) -> str:
    raw = b64encode(json.dumps(payload).encode("utf-8"))
    return TimestampSigner(secret_key).sign(raw).decode("utf-8")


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
        "branding_dir": branding_dir,
        "session_https_only": False,
        "session_max_age": 3600,
        "admin_group": "signature-admins",
        "user_group": "signature-users",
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
            "attributes": attributes or {"title": "Engineer", "phone": "555-0100"},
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

    # Unauthenticated calls must fail with 401
    assert client.get("/domains/").status_code == 401
    assert client.post("/domains/", json={"domain_name": "example.com"}).status_code == 401
    assert client.put("/domains/1", json={
        "is_active": True,
        "allow_overrides": True,
        "inject_on_replies": False,
        "trim_whitespace": True,
        "strip_device_signatures": False,
        "template_html": "<p>hi</p>",
    }).status_code == 401
    assert client.delete("/domains/1").status_code == 401

    # Regular signature-users member gets 403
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

    # Missing CSRF header -> 403
    assert client.post("/domains/", json={"domain_name": "example.com"}).status_code == 403
    # Wrong CSRF header -> 403
    assert client.post("/domains/", headers={"X-CSRF-Token": "wrong"}, json={"domain_name": "example.com"}).status_code == 403
    # Mismatched Origin -> 403
    assert client.post(
        "/domains/",
        headers={"X-CSRF-Token": csrf, "Origin": "https://evil.attacker"},
        json={"domain_name": "example.com"},
    ).status_code == 403

    # Valid CSRF succeeds
    resp = client.post("/domains/", headers={"X-CSRF-Token": csrf}, json={"domain_name": "Example.COM"})
    assert resp.status_code == 201
    assert resp.json()["domain_name"] == "example.com"

    # Logout without CSRF -> 403; with CSRF -> 303 redirect to Authentik end-session
    assert client.post("/logout", follow_redirects=False).status_code == 403
    logout_resp = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert logout_resp.status_code == 303
    assert "end-session" in logout_resp.headers["location"]
    assert "post_logout_redirect_uri=" in logout_resp.headers["location"]


def test_kill_switch_and_allow_overrides_enforcement(app_client) -> None:
    app, client, _settings = app_client
    admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
    dom = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "example.com"}).json()

    # Enable domain-wide footer on example.com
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

    # Admin disables noreply@example.com (kill switch)
    ov_resp = client.post(
        "/api/admin/overrides",
        headers={"X-CSRF-Token": admin_csrf},
        json={"user_email": "noreply@example.com", "html_content": "", "is_disabled": True, "set_by_admin": True},
    )
    assert ov_resp.status_code == 200

    # Disabled user cannot bypass kill switch via DELETE or POST /api/my-signature
    user_csrf = set_auth_session(client, email="noreply@example.com", is_admin=False, is_user=True)
    assert client.delete("/api/my-signature", headers={"X-CSRF-Token": user_csrf}).status_code == 403
    assert client.post("/api/my-signature", headers={"X-CSRF-Token": user_csrf}, json={"html_content": "<p>hack</p>"}).status_code == 403

    # Delivery endpoint returns empty html AND suppresses domain-wide footer for disabled user
    sig_resp = client.get("/api/signature/noreply@example.com", headers={"X-Engine-Key": TEST_ENGINE_KEY})
    assert sig_resp.status_code == 200
    assert sig_resp.json()["html"] == ""

    # Regular user saves custom override while allow_overrides=True
    alice_csrf = set_auth_session(client, email="alice@example.com", is_admin=False, is_user=True)
    assert client.post(
        "/api/my-signature",
        headers={"X-CSRF-Token": alice_csrf},
        json={"html_content": "<p>Alice Custom</p>"},
    ).status_code == 200

    # Admin creates an admin-enforced override for bob@example.com
    admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
    assert client.post(
        "/api/admin/overrides",
        headers={"X-CSRF-Token": admin_csrf},
        json={"user_email": "bob@example.com", "html_content": "<p>Bob Admin Override</p>", "is_disabled": False, "set_by_admin": True},
    ).status_code == 200

    # Admin turns OFF allow_overrides on example.com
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

    # Alice can no longer edit/delete self-service override AND delivery serves Master + Footer (ignoring Alice's user override!)
    alice_csrf = set_auth_session(client, email="alice@example.com", is_admin=False, is_user=True)
    assert client.post("/api/my-signature", headers={"X-CSRF-Token": alice_csrf}, json={"html_content": "<p>New</p>"}).status_code == 403
    assert client.delete("/api/my-signature", headers={"X-CSRF-Token": alice_csrf}).status_code == 403

    # Clear Authentik API URL temporarily for clean fallback delivery test
    app.state.authentik_client._settings = build_test_settings(Path("/tmp"), authentik_api_token="")
    alice_sig = client.get("/api/signature/alice@example.com", headers={"X-Engine-Key": TEST_ENGINE_KEY}).json()
    assert "Master Alice" in alice_sig["html"]
    assert "Alice Custom" not in alice_sig["html"]
    assert "Legal Disclaimer" in alice_sig["html"]

    # Bob's admin-enforced override IS still honored + domain footer!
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

    # Missing phone + missing dept triggers else & unless branches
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

        # Cache hit should make 0 HTTP calls
        res2 = await ak.fetch_user("bob@example.com")
        assert res2.status == "cache_hit"
        assert len(calls) == 1

        # Invalidate + upstream 500 should fall back to stale cache!
        ak.invalidate("bob@example.com")
        mode["fail"] = True
        res3 = await ak.fetch_user("bob@example.com")
        assert res3.status == "stale_fallback"
        assert res3.user_data["name"] == "Bob Smith"


def test_reply_short_circuit_and_footer_only_and_custom_attrs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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
        # Inject mock httpx transport into AuthentikClient
        app.state.authentik_client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

        admin_csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)
        dom = client.post("/domains/", headers={"X-CSRF-Token": admin_csrf}, json={"domain_name": "example.com"}).json()

        # Configure footer-only (empty master template) + custom attribute + inject_on_replies=False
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

        # Unauthorized engine key -> 401
        assert client.get("/api/signature/alice@example.com", headers={"X-Engine-Key": "wrong"}).status_code == 401

        # Reply with inject_on_replies=False short-circuits BEFORE calling Authentik!
        reply_resp = client.get(
            "/api/signature/alice@example.com?is_reply=true",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert reply_resp.status_code == 200
        assert reply_resp.json()["html"] == ""
        assert ak_calls == 0

        # Non-reply renders footer-only + custom attribute
        new_resp = client.get(
            "/api/signature/alice@example.com?is_reply=false",
            headers={"X-Engine-Key": TEST_ENGINE_KEY},
        )
        assert new_resp.status_code == 200
        body = new_resp.json()
        assert "Dept: Platform | Alice" in body["html"]
        assert "Dept: Platform | Alice" in body["text"]
        assert ak_calls == 1

        # Dry-run diagnostic endpoint reflects exact same result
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

    # Branding settings.json must NOT be served publicly
    (settings.branding_dir / "settings.json").write_text('{"app_name": "Secret"}', encoding="utf-8")
    (settings.branding_dir / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
    assert client.get("/branding/settings.json").status_code == 404
    assert client.get("/branding/logo.png").status_code == 200

    # Check security headers + healthz
    hz = client.get("/healthz")
    assert hz.status_code == 200
    assert hz.json()["database"] == "ok"
    assert hz.headers["x-content-type-options"] == "nosniff"
    assert hz.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in hz.headers["content-security-policy"]

    csrf = set_auth_session(client, email="admin@example.com", is_admin=True, is_user=True)

    # Reject SVG upload even with .png filename
    svg_resp = client.post(
        "/api/admin/assets",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("logo.png", b'<svg onload="alert(1)"></svg>', "image/png")},
    )
    assert svg_resp.status_code == 400

    # Accept real PNG magic bytes and serve publicly with nosniff
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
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

    # Revision history + restore + domain delete cascade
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

    # Add override then delete domain -> override cleaned up
    client.post(
        "/api/admin/overrides",
        headers={"X-CSRF-Token": csrf},
        json={"user_email": "someone@rev.example", "html_content": "<p>x</p>", "is_disabled": False},
    )
    del_dom = client.delete(f"/domains/{dom['id']}", headers={"X-CSRF-Token": csrf})
    assert del_dom.status_code == 200
    assert del_dom.json()["deleted_overrides"] == 1

    # Audit log has entries
    logs = client.get("/api/admin/audit-logs").json()
    actions = {entry["action"] for entry in logs}
    assert {"asset.upload", "domain.create", "domain.update", "domain.revision.restore", "domain.delete"}.issubset(actions)

    # Delete hosted asset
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

        # Personal UI renders cleanly and includes sandboxed iframe + no external CDNs
        user_csrf = set_auth_session(client, email="user@example.com", is_admin=False, is_user=True, name="User One")
        page = client.get("/")
        assert page.status_code == 200
        assert "cdn.quilljs.com" not in page.text
        assert "cdn.jsdelivr.net" not in page.text
        assert "/static/vendor/quill.js" in page.text
        assert "/static/vendor/alpine.min.js" in page.text
        assert "Includes domain-wide footer" in page.text
        assert not re.search(r"\bon(?:click|load|error|change|submit)=", page.text, re.IGNORECASE)

        # Personal preview includes domain-wide footer + plain text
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

        # Non-admin cannot invoke admin preview modes
        assert client.post(
            "/api/preview",
            headers={"X-CSRF-Token": user_csrf},
            json={"mode": "domain", "html_content": "<p>x</p>"},
        ).status_code == 403

        # Sanitize endpoint cleans dirty HTML
        san = client.post(
            "/api/sanitize",
            headers={"X-CSRF-Token": user_csrf},
            json={"html_content": "<img src=x onerror=alert(1)><p>Clean</p>"},
        )
        assert san.status_code == 200
        assert "onerror" not in san.json()["html_content"]
        assert "<p>Clean</p>" in san.json()["html_content"]

        # Refresh profile updates attributes from Authentik
        ref = client.post("/api/refresh-profile", headers={"X-CSRF-Token": user_csrf})
        assert ref.status_code == 200
        assert ref.json()["variables"]["office"] == "NYC"

        # Admin footer preview combines master + unsaved footer draft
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
        INSERT INTO domains VALUES (1, 'Example.COM', 1, 1, 1, 1, 0, '<p>Legacy</p>');
        INSERT INTO user_overrides VALUES (1, 'Alice@Example.COM', '<p>Alice</p>', 0);
        INSERT INTO user_overrides VALUES (2, 'Noreply@Example.COM', '', 1);
        """
    )
    conn.commit()
    conn.close()

    eng = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    run_migrations(eng)
    # Second run must be completely idempotent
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
    check.close()
    eng.dispose()
