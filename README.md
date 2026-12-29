# OpenSigWeave

<div align="center">
  <img src="docs/logo.png" alt="OpenSigWeave Logo" width="170" />

  <h3>Centralized, Self-Hosted Email Signature Gateway for Authentik &amp; Rspamd / Mailcow</h3>

  <p>
    <a href="https://github.com/TylerHats/OpenSigWeave/releases/latest"><img src="https://img.shields.io/github/v/release/TylerHats/OpenSigWeave?style=flat-square&labelColor=11161F&label=Release&color=10B981&logo=github" alt="Latest release" /></a>
    <a href="https://github.com/TylerHats/OpenSigWeave/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/TylerHats/OpenSigWeave/ci.yml?branch=main&style=flat-square&labelColor=11161F&label=Build&logo=github" alt="Build status" /></a>
    <a href="https://hub.docker.com/r/tylerhats/opensigweave"><img src="https://img.shields.io/docker/pulls/tylerhats/opensigweave?style=flat-square&labelColor=11161F&label=Docker%20pulls&color=2563EB&logo=docker" alt="Docker Hub pulls" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/TylerHats/OpenSigWeave?style=flat-square&labelColor=11161F&label=License&color=F59E0B" alt="License" /></a>
    <img src="https://img.shields.io/badge/Backend-Python%203.15%20%7C%20FastAPI-6366F1?style=flat-square&labelColor=11161F&logo=fastapi" alt="Python 3.15 FastAPI" />
  </p>
</div>

---

## Overview

**OpenSigWeave** bridges **Authentik** (Identity Management) and **Rspamd / Mailcow** (Mail Filtering) so every outgoing email gets a consistent, centrally managed HTML and plain-text signature at the mail gateway—across Outlook, Apple Mail, Thunderbird, webmail, and mobile clients without touching individual client settings.

Instead of hardcoding employee phone numbers or job titles across devices, OpenSigWeave compiles signatures dynamically during mail transit using live Authentik profile attributes, enforces domain policies and legal footers centrally, and leaves SPF, DKIM, and DMARC signing intact.

---

## 🛠️ High-Level Architecture

```mermaid
flowchart LR
    User["Mail Client (Desktop / Mobile / Webmail)"] -->|Authenticated Outbound SMTP| Mailcow["Mailcow / Rspamd Prefilter"]
    Mailcow -->|"GET /api/signature/{email}?is_reply=..."| App["OpenSigWeave (FastAPI)"]
    App <-->|OIDC SSO & Cached User Attributes| Authentik["Authentik Identity Provider"]
    App <-->|Policies, Overrides, Footers, Assets| DB["SQLite (WAL Mode)"]
    App -->|Rendered HTML + Plain Text| Mailcow
    Mailcow -->|"MIME Inject & DKIM Sign"| Recipient["Recipient Inbox"]
```

---

## ✨ Key Capabilities

| Area | Capabilities |
| :--- | :--- |
| **Gateway MIME Engine** | Boundary-aware multipart parsing (preserves `--` dividers, `multipart/digest`, and inline/named attachments), flat `text/plain` & attachment (`multipart/mixed`) → `multipart/alternative` upgrades, optional inline CID logo embedding (`multipart/related` with shared deduplicated Lua cache & size-budget guard), UTF-8 charset transcoding (CP1252/ISO-8859-1) & CRLF normalization, S/MIME/PGP/ICS skipping, quoted-history-safe reply injection, automated/list suppression, and 3 KB tail-window mobile sign-off stripping. |
| **Dynamic Templates & Conditionals** | Built-in variables (`first_name`, `last_name`, `title`, `phone`, `email`, `domain_name`), **per-domain custom Authentik attributes** (with dot-path support), **Local Fallback Profiles** for shared/non-Authentik mailboxes (auto-deactivated if later created in Authentik), API-side **plus-address (`user+tag@domain`) subaddress handling**, nested conditional blocks (`{{#if}}`, `{{else}}`, `{{#unless}}`), and a **Pre-Save Template Linter** catching unclosed blocks and unknown attributes. |
| **Domain Governance & Footers** | Per-domain **Domain-Wide Footers** appended below signatures (or standalone) that honor user kill switches; strict `allow_overrides` enforcement (`set_by_admin` overrides remain supported); per-user kill switches for service accounts (`noreply@`, `billing@`). |
| **Security Hardening** | **Three-tier RBAC** (Global Admins, Scoped Domain Admins, Multi-Signature Delegated Users), CSRF + Origin protection, `nh3` server-side HTML allowlist sanitization, `<iframe sandbox="">` previews, strict `script-src 'self'` CSP (`@alpinejs/csp`, zero `'unsafe-eval'`) with `x-ignore`-isolated Quill editors & pre-load `DOMParser` sanitization, live Authentik role revocation + webhook cache invalidation (`POST /api/webhooks/authentik`), hardened `O_NOFOLLOW` bare-metal updater, strict backup manifest verification, AES-256-GCM encrypted UI secrets, bounded rate limits, and verified Authentik API + OIDC TLS. |
| **Access Control & Delegation** | **Global-Admin-only Access Control** lets one Authentik SSO user manage delegated individual email signatures via dropdown and/or act as a scoped Domain Admin for specific domains, with live Authentik email/group verification, `Authentik` / `Local` profile badges, and flagged/disabled Global Admin protection. |
| **Assets, Branding & Crop Editor** | Scoped image bins (**Personal**, **Domain**, **Global**) with active + `orig_*` original quota accounting and edit throttling, **UI Branding Editor** (App Name, Color, Logo, Favicon), EXIF stripping, **Non-Destructive Crop / Rotate / Flip / Resize Modal** (animated GIF preservation, dark/light checkerboards & width presets), ETag `304` caching, **In-Use Deletion Warnings**, and Global Admin **Orphan Asset Cleanup**. |
| **Backups & Self-Updates** | WAL-safe SQLite + asset + branding snapshots, streaming `.tar.gz` / AES-256-GCM encrypted exports & uploads, automated backup scheduler with retention pruning, pre-restore **Archive Inspector**, hardened archive restore with stale-file cleanup, and built-in **Stable / Alpha Self-Updates** with dependency rollback safety, live restart polling, systemd `ReadWritePaths` handling, and Mailcow `opensigweave.lua` sync. |
| **Operations & Diagnostics** | **Test Lookup (Dry Run)** simulator with inline CID & skipped-image diagnostics, **Template Revision History** with one-click rollback, indexed & domain-filtered **Audit Log** with CSV/JSON export and configurable retention pruning, `/healthz` endpoint, memory-cached `AppSettingDB`, GitHub Actions CI, and automatic SQLite schema migrations. |

---

## 📧 Supported Mail Clients (Inline Reply Injection)

New outbound messages are supported across **all** mail clients, with automatic duplicate-injection (`X-OpenSigWeave-Injected`), bulk/mailing-list (`List-Id`, `Precedence`, `Auto-Submitted`, `X-Auto-Response-Suppress`), and calendar invite (`text/calendar`) guards. When **Enable Experimental Reply Injection** is active on a domain, the Lua engine detects structural quote containers and bounded multi-language attributions (`On ... wrote:`, `Am ... schrieb:`, `Le ... a écrit:`, `El ... escribió:`, `Il ... ha scritto:`, `Op ... schreef:`, `Em ... escreveu:`) to inject signatures cleanly above quoted history for:

* **Verified / Structural Pattern Supported:** Thunderbird (Desktop & Mobile), SOGo (Mailcow default), Roundcube, Nextcloud Mail, Horde, Microsoft Outlook (Classic Desktop, New Outlook, OWA/Office 365, Mac, iOS/Android), Apple Mail (macOS, iOS, iPadOS with attribution backtracking), Gmail (Web & Mobile — `.gmail_quote`, `.gmail_quote_container`, `.gmail_attr`), Proton Mail (`.protonmail_quote`, `.proton-quoted`), Yahoo/AOL Mail (`.yahoo_quoted`), Zoho Mail (`.zm_quote`, `.zmail_extra`), Zimbra, Fastmail, Spark, BlueMail, FairEmail, K-9 Mail, eM Client, Mailspring, Mailbird, and Open-Xchange.
* *Fallback Safety:* Unrecognized reply formats, decode failures, and unsupported non-UTF-8 charsets never corrupt or bounce mail—inline splitting skips safely to the message bottom or leaves the MIME part unmodified.

---

## 🚀 1. Deploying OpenSigWeave

### Prerequisites

* An active **Authentik** instance (OIDC Application + read-only Service Account API token)
* An active **Rspamd / Mailcow** deployment
* A Reverse Proxy (**Nginx**, **Caddy**, **Traefik**, etc.) terminating HTTPS
* **Docker** (multi-arch `linux/amd64` & `linux/arm64` images) **or** Python 3.11+ for bare-metal / LXC systemd installs (the pinned FastAPI, Uvicorn and SQLAlchemy releases require 3.11+)

---

### Option 1: Docker Hub (`docker run`)

Prebuilt multi-architecture images are published on Docker Hub at [**`tylerhats/opensigweave`**](https://hub.docker.com/r/tylerhats/opensigweave) (`latest`, `v3.4.0`, and the rolling `v3.4` / `v3` tags), and mirrored to GitHub Container Registry at `ghcr.io/tylerhats/opensigweave`.

> **Release automation:** publishing a GitHub Release builds the multi-arch (`linux/amd64` + `linux/arm64`) image with GitHub Actions and pushes it to Docker Hub (`tylerhats/opensigweave`) and GitHub Container Registry (`ghcr.io/tylerhats/opensigweave`) with the same tags: `:vX.Y.Z`, `:vX.Y`, `:vX` and `:latest` (stable releases only; pre-releases only get their exact tag).

1. **Generate required secrets and create `.env`:**
   ```bash
   curl -fsSL https://raw.githubusercontent.com/TylerHats/OpenSigWeave/main/.env.example -o .env
   chmod 600 .env
   python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48)); print('ENGINE_API_KEY=' + secrets.token_urlsafe(48))"
   ```
   Edit `.env` with your `APP_BASE_URL`, Authentik URL/slug/credentials, and the generated keys.

2. **Start the container:**
   ```bash
   mkdir -p data/assets branding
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

3. **Verify health:**
   ```bash
   curl -fsS http://127.0.0.1:8085/healthz
   ```

---

### Option 2: Docker Compose (Recommended)

1. **Prepare project directory, `.env`, and optional white-label branding:**
   ```bash
   mkdir -p opensigweave/data/assets opensigweave/branding && cd opensigweave
   curl -fsSL https://raw.githubusercontent.com/TylerHats/OpenSigWeave/main/docker-compose.yml -o docker-compose.yml
   curl -fsSL https://raw.githubusercontent.com/TylerHats/OpenSigWeave/main/.env.example -o .env
   chmod 600 .env
   ```
   *(Optional)* Copy `logo.png`, `favicon.ico`, and `settings.json` into `branding/` (examples are in [`branding/`](branding/)).

2. **Use [`docker-compose.yml`](docker-compose.yml):**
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
       # Optional: Connect to Mailcow's internal Docker network so Rspamd talks
       # directly to http://opensigweave:8085/api/signature without public exposure:
       # networks:
       #   - default
       #   - mailcowdockerized_mailcow-network

   # networks:
   #   mailcowdockerized_mailcow-network:
   #     external: true
   ```
   *(To build locally from a cloned GitHub checkout instead of pulling from Docker Hub, swap `image:` for `build: .`.)*

3. **Launch and verify:**
   ```bash
   docker compose pull && docker compose up -d
   curl -fsS http://127.0.0.1:8085/healthz
   ```

---

### Option 3: GitHub Source & Hardened Systemd (Linux / LXC)

1. **Create a dedicated service user and data directory:**
   ```bash
   sudo useradd --system --home-dir /var/lib/opensigweave --shell /usr/sbin/nologin opensigweave
   sudo mkdir -p /var/lib/opensigweave/assets
   sudo chown -R opensigweave:opensigweave /var/lib/opensigweave
   ```

2. **Clone the repository and install dependencies:**
   ```bash
   sudo git clone https://github.com/TylerHats/OpenSigWeave.git /opt/OpenSigWeave
   cd /opt/OpenSigWeave
   sudo python3 -m venv venv
   sudo venv/bin/pip install -r requirements.txt
   ```

3. **Configure `.env` and optional branding:**
   ```bash
   sudo cp .env.example .env
   sudo chown root:opensigweave .env
   sudo chmod 640 .env
   sudo nano .env

   # Optional branding files
   sudo cp branding/logo.png.example branding/logo.png
   sudo cp branding/favicon.ico.example branding/favicon.ico
   sudo cp branding/settings.json.example branding/settings.json
   ```

4. **Create `/etc/systemd/system/opensigweave.service`:**
   ```ini
   [Unit]
   Description=OpenSigWeave FastAPI Backend
   After=network.target

   [Service]
   User=opensigweave
   Group=opensigweave
   WorkingDirectory=/opt/OpenSigWeave
   EnvironmentFile=/opt/OpenSigWeave/.env
   Environment="DATA_DIR=/var/lib/opensigweave"
   Environment="PATH=/opt/OpenSigWeave/venv/bin:/usr/local/bin:/usr/bin:/bin"
   ExecStart=/opt/OpenSigWeave/venv/bin/uvicorn main:app --host 127.0.0.1 --port 8085 --proxy-headers --forwarded-allow-ips="127.0.0.1"
   Restart=always
   RestartSec=3

   NoNewPrivileges=true
   PrivateTmp=true
   ProtectSystem=strict
   ProtectHome=true
   ReadWritePaths=/var/lib/opensigweave /opt/OpenSigWeave/branding

   [Install]
   WantedBy=multi-user.target
   ```

5. **Start the service:**
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now opensigweave
   curl -fsS http://127.0.0.1:8085/healthz
   ```

6. *(Optional, Bare-Metal Self-Updates & Auto-Lua Sync)* Install the root-owned systemd PathExists updater watcher (zero `sudo` granted to the web process):
   ```bash
   sudo bash scripts/install-updater.sh
   ```
   Edit `/etc/opensigweave-updater.conf` and set `AUTO_UPDATE_RSPAMD_LUA="true"` if OpenSigWeave runs alongside Mailcow and should automatically sync `rspamd/opensigweave.lua` (preserving `messagebus:syslog` ownership) and restart `rspamd-mailcow` when updates touch the Lua engine. `scripts/install-updater.sh` also installs a systemd drop-in (`/etc/systemd/system/opensigweave.service.d/10-branding-rw.conf`) granting `ReadWritePaths` to both `DATA_DIR` and `BRANDING_DIR` for UI Branding edits and restores.

---

### Reverse Proxy Configuration (Nginx Example)

OpenSigWeave runs over HTTP locally and expects TLS termination at your reverse proxy (`SESSION_HTTPS_ONLY=true` by default):

```nginx
server {
    listen 443 ssl http2;
    server_name signature.yourdomain.com;

    ssl_certificate /etc/letsencrypt/live/signature.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/signature.yourdomain.com/privkey.pem;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;

    location / {
        proxy_pass http://127.0.0.1:8085;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

> **Tip:** If Rspamd communicates with OpenSigWeave over an internal Docker network or localhost, block public traffic to `/api/signature/` at the proxy (`location ^~ /api/signature/ { return 404; }`).

---

## 🔐 2. Authentik Setup

1. **OIDC Provider & Application:**
   * Create an OAuth2/OpenID Provider + Application in Authentik matching `AUTHENTIK_SLUG`.
   * Set the Redirect URI to `https://signature.yourdomain.com/auth`.
   * Enable scopes `openid`, `email`, `profile` (plus `attributes` if exposed in OIDC claims).
   * Assign portal users to `signature-users` and administrators to `signature-admins` (overridable via `USER_GROUP` / `ADMIN_GROUP`).

2. **Least-Privilege API Service Account:**
   * Create a dedicated **Service Account** user in Authentik (avoid binding full superuser accounts).
   * Grant read-only user lookup permissions (`authentik_core.view_user`).
   * Create an **App Token (Intent: API Token)** and set it as `AUTHENTIK_API_TOKEN` in `.env`.

---

## 📬 3. Rspamd / Mailcow Lua Engine Setup

1. **Copy the Lua plugin into Mailcow:**
   ```bash
   cp rspamd/opensigweave.lua /opt/mailcow-dockerized/data/conf/rspamd/plugins.d/opensigweave.lua
   chown messagebus:syslog /opt/mailcow-dockerized/data/conf/rspamd/plugins.d/opensigweave.lua
   ```

2. **Configure `opensigweave.conf` (no secrets inside `.lua`):**
   Copy [`rspamd/opensigweave.conf.example`](rspamd/opensigweave.conf.example) to `/opt/mailcow-dockerized/data/conf/rspamd/local.d/opensigweave.conf` and include it from `/opt/mailcow-dockerized/data/conf/rspamd/rspamd.conf.local`:
   ```hcl
   .include "$LOCAL_CONFDIR/local.d/opensigweave.conf"
   ```
   Either set `OPENSIGWEAVE_API_URL` and `OPENSIGWEAVE_API_KEY` as environment variables on `rspamd-mailcow` in Mailcow's `docker-compose.override.yml`, or enter them directly in `local.d/opensigweave.conf` (`chmod 640`, `chown root:messagebus`). Leave `inline_cid_enabled = true` (default) if you enable per-domain inline CID logo embedding, or set `inline_cid_enabled = false` to disable CID attachments globally in Rspamd.

3. **Restart Rspamd and verify initialization:**
   ```bash
   cd /opt/mailcow-dockerized
   docker compose restart rspamd-mailcow
   docker compose logs --tail 50 rspamd-mailcow | grep -i opensigweave
   ```
   Expected log line: `init lua module opensigweave from /etc/rspamd/plugins.d/opensigweave.lua`.

---

## ⚙️ Environment Variables Reference

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `SECRET_KEY` | Yes | — | Session cookie signing secret (**must be ≥ 32 chars**; app refuses to start otherwise). |
| `ENGINE_API_KEY` | Yes | — | Shared secret checked via constant-time `X-Engine-Key` comparison by Rspamd. |
| `APP_BASE_URL` | Recommended | — | External HTTPS URL (used for OIDC callbacks and hosted asset URLs). |
| `AUTHENTIK_URL` | Yes | — | Base URL of your Authentik instance (e.g., `https://auth.yourdomain.com`). |
| `AUTHENTIK_SLUG` | Yes | — | Authentik application slug. |
| `CLIENT_ID` / `CLIENT_SECRET` | Yes | — | OIDC provider credentials. |
| `AUTHENTIK_API_TOKEN` | Recommended | — | Read-only Authentik Service Account API token (or configure encrypted via **Admin → Branding & Settings** when omitted from `.env`). |
| `AUTHENTIK_WEBHOOK_SECRET` | Optional | — | Shared Bearer / `X-Webhook-Secret` token for `POST /api/webhooks/authentik` cache & role invalidation (or configure encrypted in **Admin → Branding & Settings**). |
| `DATA_DIR` | No | `.` (`/data` in Docker) | Directory holding `opensigweave.db`, `assets/`, and `backups/`. |
| `BRANDING_DIR` | No | `branding` (`/app/branding`) | Writable directory containing optional `logo.png`, `favicon.ico`, and `settings.json`. |
| `ENV_FILE_PATH` | No | `.env` | Path to `.env` for encrypted backup exports & bare-metal restores. |
| `GITHUB_TOKEN` | No | — | Optional GitHub PAT for higher API rate limits when checking updates. |
| `UPDATE_WEBHOOK_URL` / `UPDATE_WEBHOOK_TOKEN` | No | — | Optional external webhook/Watchtower endpoint for Docker update triggers (no Docker socket needed). |
| `AUTHENTIK_CA_BUNDLE` / `AUTHENTIK_TLS_VERIFY` | No | `true` | Custom CA certificate path (or `false` to disable) enforced across both Authentik API requests and OIDC login calls. |
| `AUTHENTIK_CACHE_TTL` | No | `300` | Seconds to cache Authentik user lookups (with stale fallback on error). |
| `SESSION_HTTPS_ONLY` | No | `true` | Enforce `Secure` flag on session cookies (`false` only for local HTTP dev). |
| `SESSION_MAX_AGE` | No | `28800` | Session cookie lifetime in seconds (8 hours default). |
| `SESSION_ROLE_REVALIDATE_SECONDS` / `SESSION_ROLE_GRACE_SECONDS` | No | `60` / `300` | Live Authentik group/active-status revalidation interval and fail-closed admin grace window for active sessions. |
| `ADMIN_GROUP` / `USER_GROUP` | No | `signature-admins` / `signature-users` | Authentik group names controlling portal roles. |
| `FORWARDED_ALLOW_IPS` | Reverse Proxy | `127.0.0.1` | Comma-separated proxy IPs/CIDRs trusted by Uvicorn `--proxy-headers` (e.g., `127.0.0.1,172.16.0.0/12` in Docker so caller IPs/rate limits work accurately). |
| `DATABASE_URL` | No | `sqlite:///<DATA_DIR>/opensigweave.db` | SQLAlchemy database URL. **Only file-backed SQLite is supported in practice**: schema migrations use SQLite `PRAGMA`s and the backup/restore feature requires a SQLite file. Other backends (e.g. PostgreSQL) would also need a driver that is not shipped in the image, so leave this unset unless you know you need to relocate the SQLite file. |
| `LOG_LEVEL` | No | `INFO` | Python log level for the app (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). Case-insensitive. |
| `OPENSIGWEAVE_INLINE_CID` | No | `true` | **Read by the Rspamd plugin (`rspamd/opensigweave.lua`), not by the OpenSigWeave app.** Set it on the `rspamd-mailcow` container (like `OPENSIGWEAVE_API_URL` / `OPENSIGWEAVE_API_KEY`) to enable (`1`/`true`/`yes`/`on`) or disable (`0`/`false`/`no`/`off`) inline CID logo embedding globally. The `inline_cid_enabled` option in `local.d/opensigweave.conf` takes precedence over this variable. |

---

## 💡 Template & Editor Guide

* **Built-in Variables:** `{{ first_name }}`, `{{ last_name }}`, `{{ title }}`, `{{ phone }}`, `{{ email }}`, `{{ domain_name }}`
* **Per-Domain Custom Attributes:** Add mappings in **Admin → Settings & Templates** (e.g. key `department` → Authentik attr `department` or `profile.department`), then use `{{ department }}` (or `{{ attr.department }}`).
* **Conditional Blocks:** Wrap optional fields or `<tr>` table rows cleanly:
  ```html
  {{#if phone}}<p>Phone: {{ phone }}</p>{{/if}}
  {{#if title}}<p>{{ title }}</p>{{else}}<p>Team Member</p>{{/if}}
  {{#unless mobile}}<p>Desk contact only</p>{{/unless}}
  ```
* **Domain-Wide Footers:** Configure a mandatory disclaimer in each domain's second editor. Footers append below any master or user signature (or render standalone if no main signature exists) and automatically stay off when a user override has the kill switch enabled.
* **Hosted & Optional Inline CID Images:** Upload logos under **Admin → Image Assets** and insert via **Insert Image** so outgoing messages use reliable HTTPS URLs by default, or toggle **Embed Inline CID Logos** per domain to rewrite hosted asset images into `cid:` MIME attachments (`multipart/related`) for strict corporate mail clients. Images exceeding 512 KB individually (or 1 MB combined) stay as hosted URLs and are surfaced in **Admin → Dry-Run** diagnostics.
* **Pre-Save Template Linter:** Click **Check Template** (or save templates) to automatically flag unclosed/mismatched `{{#if}}`/`{{#unless}}` blocks, stray `{{else}}` tags, and unrecognized `{{ variable }}` attribute names before publishing.

---

## 🔄 Upgrading to v3.4.1

1. **Automated Schema Migration:** `migrations.py` automatically upgrades existing SQLite databases to schema **v7** (`delegated_access`, `asset_domains`, `app_settings`, `local_profiles`, `embed_inline_images`, indexed `user_overrides.domain_name`, composite audit log index, and asset metadata) without data loss, including safe case-variant deduplication.
2. **Strict CSP & Security Hardening:** UI templates use `@alpinejs/csp` (`script-src 'self'` with `'unsafe-eval'` removed) and `x-ignore`-isolated Quill editors with pre-insertion HTML sanitization. Sessions periodically revalidate Authentik group membership and active status (`SESSION_ROLE_REVALIDATE_SECONDS`), and optional Authentik webhook events (`POST /api/webhooks/authentik`) clear caches immediately. Always run Uvicorn with a single worker (`--workers 1`, default) alongside SQLite/in-memory rate limiters.
3. **Audit Log Retention & Streaming Backups:** Configure optional automatic **Audit Log Retention (Days)** under **Admin → Branding & Settings** (`0` retains history indefinitely; non-zero prunes old entries during periodic maintenance ticks). Encrypted backup exports and archive uploads stream cleanly via temporary files to limit memory usage.
4. **Rich Signatures for Attachment Emails & Inline CID Embedding:** Plain-text emails with attachments (`multipart/mixed`) upgrade cleanly to nested `multipart/alternative` (matching standalone plain-text upgrades), and domains can opt into inline CID image embedding in `opensigweave.lua` (`inline_cid_enabled = true`; copy the updated `rspamd/opensigweave.lua` to Mailcow and restart `rspamd-mailcow`).
5. **Quill NBSP Template Normalization:** Rich-text templates saved with HTML non-breaking spaces inside tokens (e.g., `{{&nbsp;first_name&nbsp;}}`) render cleanly out of the box—existing database templates compile immediately without re-saving, and newly saved templates normalize tokens automatically.
6. **Local Fallback Profiles (Non-Authentik Delegated Mailboxes):** Delegated/role addresses verified as absent from Authentik automatically show a `Local` badge and **Edit Local Profile** modal even when `allow_overrides` is disabled on the domain. If an address is later created in Authentik, Authentik takes priority and the dormant local profile automatically deactivates. Delegated accounts that exist in Authentik hide the profile edit button to avoid confusion.
7. **Bare-Metal Systemd Updater & Branding Permissions:** Run `sudo bash scripts/install-updater.sh` (or trigger an update from **Admin → Updates**) so `/etc/systemd/system/opensigweave.service.d/10-branding-rw.conf` ensures `ReadWritePaths` includes `branding/`, installs the symlink-hardened updater, adds system tools to `PATH`, and auto-syncs `rspamd/opensigweave.lua` with `messagebus:syslog` ownership.
8. **Plus-Address Subaddress Handling (Optional):** Global Admins can enable `user+tag@domain` sender resolution under **Admin → Branding & Settings → Security & Upload Quotas** to resolve Authentik attributes (and optionally overrides/kill switches) from the base mailbox address.
9. **Security & Maintenance Releases (`v3.3.1` – `v3.3.3`):** No schema or configuration changes. The Docker image moves to Python 3.13 (`python:3.13-slim`) with patched dependencies, strips `pip` from the runtime image, and sanitizes signature HTML in linear time.
10. **What's New in `v3.4.0`:** Adds Global Admin **Reverse Proxy & Deployment Diagnostics** in **Branding & Settings**, clearer OOBE SSO/reverse-proxy guidance and startup checks, case/port-normalized `APP_BASE_URL` host matching for Origin/CSRF and inline CID rewriting, hardened domain authorization on `POST /api/lint-template` and unique template linter `x-for` keys, null/non-dict `context.model` handling on `POST /api/webhooks/authentik`, and linear-time incremental lowercase slicing in `rspamd/opensigweave.lua` (**remember to sync `rspamd/opensigweave.lua` to Mailcow and restart `rspamd-mailcow`**).
11. **What's New in `v3.4.1`:** Upgrades the runtime and Docker image to Python 3.15 (`python:3.15-slim`, patching Debian `shadow-utils` `CVE-2026-150246`), updates core Python dependencies (`fastapi`, `uvicorn`, `starlette`, `authlib`, `idna`), and hardens CI workflows. No database schema, configuration, or `rspamd/opensigweave.lua` changes since `v3.4.0`.
12. **Docker Users:** Ensure your `./branding:/app/branding` volume mount is read-write (not `:ro`) so **Branding & Settings** edits and backup restores work cleanly, then pull `tylerhats/opensigweave:v3.4.1` (or `:latest`; also available as `ghcr.io/tylerhats/opensigweave`).

---

## 🔄 Upgrading from v1.x / v2.0.0 to v3.0.0

1. Back up `opensigweave.db` and `.env`.
2. Verify `SECRET_KEY` in `.env` is **at least 32 characters** (v3.0.0 removes the insecure fallback key and refuses to boot with weak secrets).
3. Move `ENGINE_API_KEY` and `API_URL_BASE` out of `opensigweave.lua` into `/opt/mailcow-dockerized/data/conf/rspamd/local.d/opensigweave.conf` (included from `rspamd.conf.local`).
4. Start v3.0.0 — `migrations.py` automatically applies versioned SQLite schema upgrades (`footer_enabled`, `footer_html`, `custom_attributes_json`, `set_by_admin`, lowercase normalization) without data loss.

---

## 🙏 Acknowledgments & Licensing

OpenSigWeave's Rspamd injection engine (`opensigweave.lua`) was originally inspired by the MIME handling approach in **Mailcow**'s `MOO_FOOTER` module.

### 🚀 Community Expansion — [VeiglbergTech/OpenSigWeave](https://github.com/VeiglbergTech/OpenSigWeave)

A huge thank you to **Martin Walleitner ([VeiglbergTech](https://github.com/VeiglbergTech))** for building upon OpenSigWeave and taking the original vision so much further in his independently maintained expansion, **[VeiglbergTech/OpenSigWeave](https://github.com/VeiglbergTech/OpenSigWeave)** ([Documentation](https://docs.opensigweave.de)).

While this repository stays focused on being a lightweight, single-container SQLite + Authentik + Mailcow solution, Martin's edition expands the concept into a full enterprise-oriented platform featuring:
* **PostgreSQL + Alembic Migrations:** Scalable relational backend designed for larger multi-domain deployments.
* **Expanded Identity & Authentication:** Support for **LDAP / Active Directory**, **Authentik / OIDC**, local administrator sign-in, and per-domain fallback attributes.
* **Advanced Signature Management:** Signature groups, rotation, scheduled campaigns, centralized sender/domain rules, and inline **CID image embedding**.
* **Modular, Mail-Server-Agnostic Design:** A decoupled rendering engine built to support adapters beyond Mailcow/Rspamd, along with an encrypted backup and restore suite.

If your environment calls for those expanded capabilities, definitely check out his project — it's been awesome seeing the idea evolve in such a thoughtful, capable direction!

---

Copyright (C) 2026 Tyler Hatfield.

Released under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

### How this project is built:
_I'm not a classically trained developer. I'm more of a project architect and manager. I work with several AI agents to build out code bases, fix bugs and maintain my projects. I take great care in their design, testing and hardening, though my lack of a traditional software background may show from time to time, so I appreciate all feedback! Everything I post in issues, PRs, emails or chat messages is written directly by me, never an agent._
