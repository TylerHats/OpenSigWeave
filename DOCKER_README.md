# OpenSigWeave

**OpenSigWeave** is a self-hosted, centralized email signature gateway that bridges **Authentik** and **Rspamd / Mailcow**, injecting live-attribute HTML and plain-text signatures (plus optional domain-wide footers) seamlessly at the mail server.

This repository hosts the official multi-architecture Docker image (`linux/amd64` and `linux/arm64`) for OpenSigWeave.

---

## Available Tags

* `tylerhats/opensigweave:latest` — Latest stable release (`v3.4.1`)
* `tylerhats/opensigweave:v3.4` / `:v3` — Rolling tags that follow the latest v3.4.x / v3.x release
* `tylerhats/opensigweave:v3.4.1` — Pinned v3.4.1 release
* `tylerhats/opensigweave:v3.4.0` — Pinned v3.4.0 release
* `tylerhats/opensigweave:v3.3.3` — Pinned v3.3.3 release
* `tylerhats/opensigweave:v3.3.2` — Pinned v3.3.2 release
* `tylerhats/opensigweave:v3.3.1` — Pinned v3.3.1 release
* `tylerhats/opensigweave:v3.3.0` — Pinned v3.3.0 release
* `tylerhats/opensigweave:v3.2.1` — Pinned v3.2.1 release
* `tylerhats/opensigweave:v3.2.0` — Pinned v3.2.0 release
* `tylerhats/opensigweave:v3.1.1` — Pinned v3.1.1 release
* `tylerhats/opensigweave:v3.1.0` — Pinned v3.1.0 release
* `tylerhats/opensigweave:v3.0.1` — Pinned v3.0.1 release
* `tylerhats/opensigweave:v3.0.0` — Pinned v3.0.0 release

---

## Quickstart (Docker Compose)

1. Generate strong secrets for `.env`:
   ```bash
   python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48)); print('ENGINE_API_KEY=' + secrets.token_urlsafe(48))"
   ```

2. Create a `.env` file alongside your `docker-compose.yml`:
   ```dotenv
   SECRET_KEY="replace_with_at_least_32_random_characters"
   APP_BASE_URL="https://signature.yourdomain.com"
   AUTHENTIK_URL="https://auth.yourdomain.com"
   AUTHENTIK_SLUG="opensigweave"
   CLIENT_ID="your_authentik_client_id"
   CLIENT_SECRET="your_authentik_client_secret"
   AUTHENTIK_API_TOKEN="your_authentik_readonly_service_token"
   ENGINE_API_KEY="replace_with_generated_engine_key"
   ```

3. Create `docker-compose.yml`:
   ```yaml
   services:
     opensigweave:
       image: tylerhats/opensigweave:latest
       container_name: opensigweave
       restart: unless-stopped
       env_file:
         - .env
       environment:
         DATA_DIR: /data
         BRANDING_DIR: /app/branding
       ports:
         - "127.0.0.1:8085:8085"
       volumes:
         - ./data:/data
         - ./branding:/app/branding
       # Optional: Attach to Mailcow's network so Rspamd reaches
       # http://opensigweave:8085/api/signature internally:
       # networks:
       #   - default
       #   - mailcowdockerized_mailcow-network

   # networks:
   #   mailcowdockerized_mailcow-network:
   #     external: true
   ```

4. Start the container and verify `/healthz`:
   ```bash
   mkdir -p data/assets branding
   docker compose up -d
   curl -fsS http://127.0.0.1:8085/healthz
   ```

---

## Quickstart (`docker run`)

```bash
docker run -d \
  --name opensigweave \
  --restart unless-stopped \
  -p 127.0.0.1:8085:8085 \
  --env-file .env \
  -e DATA_DIR=/data \
  -e BRANDING_DIR=/app/branding \
  -v "$(pwd)/data:/data" \
  -v "$(pwd)/branding:/app/branding" \
  tylerhats/opensigweave:latest
```

---

## Persistent Volumes

* `/data` — Stores `opensigweave.db` (SQLite in WAL mode), `/data/assets` (uploaded hosted signature images + preserved originals), and `/data/backups` (manual & scheduled backups).
* `/app/branding` *(read-write recommended)* — Stores UI-managed or pre-placed white-label files (`logo.png`, `favicon.ico`, `settings.json`) and allows backup restore of branding assets.

---

## Key Environment Variables

| Variable | Required | Default | Purpose |
| :--- | :---: | :--- | :--- |
| `SECRET_KEY` | Yes | — | Session signing secret (minimum 32 characters; container fails fast if shorter). |
| `ENGINE_API_KEY` | Yes | — | Shared key sent by Rspamd in `X-Engine-Key`. |
| `APP_BASE_URL` | Recommended | — | External HTTPS URL for OIDC redirects and hosted asset URLs. |
| `AUTHENTIK_URL` | Yes | — | Base URL of your Authentik server. |
| `AUTHENTIK_SLUG` | Yes | — | Authentik application slug. |
| `CLIENT_ID` / `CLIENT_SECRET` | Yes | — | OIDC application credentials. |
| `AUTHENTIK_API_TOKEN` | Recommended | — | Read-only service account token (`authentik_core.view_user`), or set encrypted via the UI when omitted from `.env`. |
| `AUTHENTIK_WEBHOOK_SECRET` | Optional | — | Shared Bearer / `X-Webhook-Secret` token for `POST /api/webhooks/authentik` cache & role invalidation (or configure encrypted via UI). |
| `AUTHENTIK_CA_BUNDLE` / `AUTHENTIK_TLS_VERIFY` | No | `true` | Custom CA certificate path (or `false` to disable) enforced across both Authentik API lookups and OIDC calls. |
| `AUTHENTIK_CACHE_TTL` | No | `300` | Authentik attribute cache TTL in seconds. |
| `SESSION_HTTPS_ONLY` | No | `true` | Set `false` only for local non-HTTPS testing. |
| `SESSION_ROLE_REVALIDATE_SECONDS` / `SESSION_ROLE_GRACE_SECONDS` | No | `60` / `300` | Live Authentik role/active revalidation interval and fail-closed admin grace window. |
| `ADMIN_GROUP` / `USER_GROUP` | No | `signature-admins` / `signature-users` | Authentik groups governing portal access. |
| `FORWARDED_ALLOW_IPS` | Reverse Proxy | `127.0.0.1` | Trusted proxy IPs/CIDRs for Uvicorn `--proxy-headers` (e.g., `127.0.0.1,172.16.0.0/12` on Docker bridges; run `--workers 1`). |
| `DATABASE_URL` | No | `sqlite:////data/opensigweave.db` | SQLAlchemy URL. Only file-backed SQLite is supported (migrations and backup/restore depend on it); the default under `/data` is what you want in Docker. |
| `LOG_LEVEL` | No | `INFO` | App log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). |
| `OPENSIGWEAVE_INLINE_CID` | No | `true` | Rspamd-side setting (read by `rspamd/opensigweave.lua` on the `rspamd-mailcow` container, not by this container): globally enable/disable inline CID logo embedding. `inline_cid_enabled` in `local.d/opensigweave.conf` overrides it. |

---

## Highlights in v3.4.1

* **Python 3.15 Runtime & Dependency Updates:** Upgraded the Docker image (`python:3.15-slim`, patching Debian `shadow-utils` `CVE-2026-150246`), CI, and documentation to Python 3.15, updated `fastapi`, `uvicorn`, `starlette`, `authlib`, and `idna`, and migrated Dependabot auto-merge to a zero-checkout `workflow_run` trigger. No schema, configuration, or Rspamd Lua changes.

## Highlights in v3.4.0

* **Reverse-Proxy & OOBE Diagnostics:** Added a read-only **Reverse Proxy & Deployment Diagnostics** card under **Admin → Branding & Settings** (`APP_BASE_URL`, `FORWARDED_ALLOW_IPS` source/value, `SESSION_HTTPS_ONLY`, proxy-header trust checks, copyable OIDC Redirect URI, and actionable warnings), clearer unconfigured-OIDC / HTTP-over-HTTPS error pages, and startup configuration warnings.
* **Security & Template Linter Hardening:** Enforced domain authorization on `POST /api/lint-template`, normalized `APP_BASE_URL` host/port matching for Origin/CSRF and inline CID rewriting, fixed duplicate `:key` values in template linter `x-for` lists, guarded `POST /api/webhooks/authentik` against null/non-dict `context.model`, and optimized `rspamd/opensigweave.lua` incremental lowercase slicing.

## v3.3.1 – v3.3.3 Maintenance Releases

* No schema or configuration changes. Patched Python dependencies, the Python 3.13 (`python:3.13-slim`) base image, and `pip` is no longer shipped in the runtime image (it is only used at build time).
* Every tag is also published to GitHub Container Registry as `ghcr.io/tylerhats/opensigweave:<tag>`.

## Highlights in v3.3.0

* **Strict CSP & Security Hardening:** Migrated UI bindings to `@alpinejs/csp` (`script-src 'self'` without `'unsafe-eval'`), isolated Quill editors with `x-ignore` + `DOMParser` sanitization, added live Authentik role revocation + webhook cache invalidation (`POST /api/webhooks/authentik`), and hardened backup manifest & quota checks (counting immutable `orig_*` originals + throttling `/edit`).
* **Rich Signatures & Inline CID Embedding:** Plain-text attachment emails (`multipart/mixed`) upgrade cleanly to nested `multipart/alternative`, and domains can opt into inline CID logo embedding (`cid:` attachments via `opensigweave.lua`) with Dry-Run diagnostics.
* **Template Linter & Streaming Operations:** Pre-save template syntax/variable linter catches unclosed `{{#if}}` blocks and unknown attributes, streaming backup export/restore avoids full-archive buffering, configurable audit log retention prunes old logs on schedule ticks, and schema migrations upgrade cleanly to **v7**.

---

## Rspamd / Mailcow Integration & Documentation

OpenSigWeave includes a companion Rspamd Lua plugin (`rspamd/opensigweave.lua`) and example configuration (`rspamd/opensigweave.conf.example`) for Mailcow.

For full setup guides (Nginx reverse proxy, Authentik configuration, Mailcow Rspamd Lua setup, conditional template syntax, and upgrading from v2.x/v3.x), visit the GitHub repository:

* [GitHub Repository & Full Documentation](https://github.com/TylerHats/OpenSigWeave)
* [Release v3.4.1 Notes](https://github.com/TylerHats/OpenSigWeave/releases/tag/v3.4.1)
