"""End-to-end OIDC login tests against a throwaway in-process identity provider.

Exercises the real Authlib code path used by ``/login`` and ``/auth`` (discovery, state/nonce,
code exchange, ID-token signature + claim validation) so dependency upgrades of Authlib/cryptography/
httpx/starlette are covered by CI instead of only by mocked sessions.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

# main.py builds its app at import time and needs these; importing tests.test_opensigweave
# (which also sets them) is not guaranteed to happen first, e.g. in CI collection order.
os.environ.setdefault("SECRET_KEY", "test-secret-key-at-least-32-characters-long-1234")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-super-secret-value")

from main import create_app  # noqa: E402
from tests.test_opensigweave import build_test_settings  # noqa: E402

SLUG = "opensigweave"
CLIENT_ID = "test-client"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _int_b64u(value: int) -> str:
    return _b64u(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class FakeIdP:
    """Minimal OIDC provider: discovery, JWKS and token endpoints, RS256 ID tokens."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.nonce = ""
        self.sign_with_other_key = False
        self.groups: list[str] = ["signature-admins"]
        handler = self._make_handler()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.issuer = f"{self.base}/application/o/{SLUG}/"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _sign(self, signing_key: rsa.RSAPrivateKey, claims: dict[str, Any]) -> str:
        header = {"alg": "RS256", "typ": "JWT", "kid": "k1"}
        signing_input = f"{_b64u(json.dumps(header).encode())}.{_b64u(json.dumps(claims).encode())}"
        sig = signing_key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input}.{_b64u(sig)}"

    def _id_token(self) -> str:
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "sub": "user-1",
            "aud": CLIENT_ID,
            "exp": now + 300,
            "iat": now,
            "nonce": self.nonce,
            "email": "Alice@Example.com",
            "name": "Alice Example",
            "given_name": "Alice",
            "family_name": "Example",
            "groups": self.groups,
        }
        return self._sign(self.other_key if self.sign_with_other_key else self.key, claims)

    def _make_handler(self):
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:  # silence
                return

            def _send_json(self, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path.endswith("/.well-known/openid-configuration"):
                    self._send_json(
                        {
                            "issuer": idp.issuer,
                            "authorization_endpoint": f"{idp.base}/application/o/authorize/",
                            "token_endpoint": f"{idp.base}/application/o/token/",
                            "jwks_uri": f"{idp.base}/application/o/{SLUG}/jwks/",
                            "userinfo_endpoint": f"{idp.base}/application/o/userinfo/",
                            "response_types_supported": ["code"],
                            "subject_types_supported": ["public"],
                            "id_token_signing_alg_values_supported": ["RS256"],
                        }
                    )
                elif path.endswith("/jwks/"):
                    pub = idp.key.public_key().public_numbers()
                    self._send_json(
                        {
                            "keys": [
                                {
                                    "kty": "RSA",
                                    "alg": "RS256",
                                    "use": "sig",
                                    "kid": "k1",
                                    "n": _int_b64u(pub.n),
                                    "e": _int_b64u(pub.e),
                                }
                            ]
                        }
                    )
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
                if urlparse(self.path).path.endswith("/token/"):
                    self._send_json(
                        {
                            "access_token": "access-token-1",
                            "token_type": "Bearer",
                            "expires_in": 300,
                            "id_token": idp._id_token(),
                        }
                    )
                else:
                    self.send_response(404)
                    self.end_headers()

        return Handler


@pytest.fixture()
def idp():
    server = FakeIdP()
    server.start()
    try:
        yield server
    finally:
        server.stop()


def _login_and_callback(client: TestClient, idp: FakeIdP) -> Any:
    login = client.get("/login", follow_redirects=False)
    assert login.status_code in (302, 307)
    query = parse_qs(urlparse(login.headers["location"]).query)
    assert query["client_id"] == [CLIENT_ID]
    idp.nonce = query["nonce"][0]
    return client.get("/auth", params={"code": "auth-code-1", "state": query["state"][0]}, follow_redirects=False)


def _client(tmp_path: Path, idp: FakeIdP) -> TestClient:
    settings = build_test_settings(tmp_path, authentik_url=idp.base, authentik_slug=SLUG, client_id=CLIENT_ID)
    return TestClient(create_app(custom_settings=settings), base_url="http://testserver")


def test_oidc_login_flow_accepts_validly_signed_id_token(tmp_path: Path, idp: FakeIdP) -> None:
    with _client(tmp_path, idp) as client:
        resp = _login_and_callback(client, idp)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/"
        # Session established: protected page no longer bounces to /login.
        home = client.get("/", follow_redirects=False)
        assert home.status_code == 200


def test_oidc_login_flow_rejects_id_token_signed_with_wrong_key(tmp_path: Path, idp: FakeIdP) -> None:
    idp.sign_with_other_key = True
    with _client(tmp_path, idp) as client:
        resp = _login_and_callback(client, idp)
        assert resp.status_code == 401
        follow = client.get("/", follow_redirects=False)
        assert follow.status_code == 307 and "/login" in follow.headers["location"]


def test_oidc_login_flow_rejects_nonce_mismatch(tmp_path: Path, idp: FakeIdP) -> None:
    with _client(tmp_path, idp) as client:
        login = client.get("/login", follow_redirects=False)
        query = parse_qs(urlparse(login.headers["location"]).query)
        idp.nonce = "not-the-nonce-that-was-sent"
        resp = client.get("/auth", params={"code": "c", "state": query["state"][0]}, follow_redirects=False)
        assert resp.status_code == 401


def test_oidc_login_flow_rejects_user_without_required_group(tmp_path: Path, idp: FakeIdP) -> None:
    idp.groups = ["some-other-group"]
    with _client(tmp_path, idp) as client:
        resp = _login_and_callback(client, idp)
        assert resp.status_code == 403
