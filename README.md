# OpenSigWeave

<div align="center">
  <img src="docs/logo.png" alt="OpenSigWeave Logo" width="170" />

  <h3>Centralized, Self-Hosted Email Signature Gateway for Authentik &amp; Rspamd / Mailcow</h3>

  <p>
    <a href="https://github.com/TylerHats/OpenSigWeave/releases/tag/v3.2.1"><img src="https://img.shields.io/badge/Release-v3.2.1-10B981?style=flat-square&labelColor=11161F&logo=github" alt="Release v3.2.1" /></a>
    <a href="https://hub.docker.com/r/tylerhats/opensigweave"><img src="https://img.shields.io/badge/Docker%20Hub-tylerhats%2Fopensigweave-2563EB?style=flat-square&labelColor=11161F&logo=docker" alt="Docker Hub" /></a>
    <img src="https://img.shields.io/badge/Arch-linux%2Famd64%20%7C%20linux%2Farm64-38BDF8?style=flat-square&labelColor=11161F" alt="Multi-Arch amd64 | arm64" />
    <img src="https://img.shields.io/badge/Backend-Python%203.12%20%7C%20FastAPI-6366F1?style=flat-square&labelColor=11161F&logo=fastapi" alt="Python 3.12 FastAPI" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-F59E0B?style=flat-square&labelColor=11161F" alt="License GPL-3.0" /></a>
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
| **Gateway MIME Engine** | Boundary-aware multipart parsing (preserves `--` dividers, `multipart/digest`, and inline/named attachments), flat `text/plain` → `multipart/alternative` upgrades, flat `text/html` injection, UTF-8 charset transcoding (CP1252/ISO-8859-1) & CRLF normalization, nested S/MIME, PGP & calendar invite skipping, inline reply placement with duplicate guards, automated/list suppression, mobile sign-off stripping, and O(1) tail whitespace normalization. |
| **Dynamic Templates & Conditionals** | Built-in variables (`first_name`, `last_name`, `title`, `phone`, `email`, `domain_name`), **per-domain custom Authentik attributes** (with dot-path support), **Local Fallback Profiles** for shared/non-Authentik mailboxes (auto-deactivated if later created in Authentik), API-side **plus-address (`user+tag@domain`) subaddress handling**, and nested conditional blocks (`{{#if}}`, `{{else}}`, `{{#unless}}`). |
| **Domain Governance & Footers** | Per-domain **Domain-Wide Footers** appended below signatures (or standalone) that honor user kill switches; strict `allow_overrides` enforcement (`set_by_admin` overrides remain supported); per-user kill switches for service accounts (`noreply@`, `billing@`). |
| **Security Hardening** | **Three-tier RBAC** (Global Admins, Scoped Domain Admins, Multi-Signature Delegated Users), CSRF + Origin protection, `nh3` server-side HTML allowlist sanitization, `<iframe sandbox="">` previews, strict CSP with self-hosted Quill 2 & Alpine.js, `SECRET_KEY` enforcement, constant-time `X-Engine-Key` checks, AES-256-GCM encrypted UI settings, sliding-window rate limits, CSV formula-injection escaping, and verified Authentik TLS. |
| **Access Control & Delegation** | **Global-Admin-only Access Control** lets one Authentik SSO user manage delegated individual email signatures via dropdown and/or act as a scoped Domain Admin for specific domains, with live Authentik email/group verification, `Authentik` / `Local` profile badges, and flagged/disabled Global Admin protection. |
| **Assets, Branding & Crop Editor** | Scoped image bins (**Personal**, **Domain**, **Global**) with configurable upload/storage quotas, **UI Branding Editor** (App Name, Color, Logo, Favicon), EXIF stripping, **Non-Destructive Crop / Rotate / Flip / Resize Modal** (with dark/light transparency checkerboards & signature width presets), **In-Use Deletion Warnings**, and Global Admin **Orphan Asset Cleanup**. |
| **Backups & Self-Updates** | WAL-safe SQLite + asset + branding snapshots, automated backup scheduler with retention pruning, pre-restore **Archive Inspector**, opt-in **AES-256-GCM encrypted exports** including `.env`, hardened archive restore, and built-in **Stable / Alpha Self-Updates** with live restart polling, systemd `ReadWritePaths` handling, and Mailcow `opensigweave.lua` change alerts / auto-sync. |
| **Operations & Diagnostics** | **Test Lookup (Dry Run)** simulator, **Template Revision History** with one-click rollback, domain-filtered & searchable **Audit Log** with CSV/JSON export (toggleable for Domain Admins), `/healthz` endpoint, UI-configurable Authentik API token, and automatic SQLite schema migrations. |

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
* **Docker** (multi-arch `linux/amd64` & `linux/arm64` images) **or** Python 3.10+ for bare-metal / LXC systemd installs

---

### Option 1: Docker Hub (`docker run`)

Prebuilt multi-architecture images are published on Docker Hub at [**`tylerhats/opensigweave`**](https://hub.docker.com/r/tylerhats/opensigweave) (`latest` and `v3.2.1`).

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
   Either set `OPENSIGWEAVE_API_URL` and `OPENSIGWEAVE_API_KEY` as environment variables on `rspamd-mailcow` in Mailcow's `docker-compose.override.yml`, or enter them directly in `local.d/opensigweave.conf` (`chmod 640`, `chown root:messagebus`).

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
| `DATA_DIR` | No | `.` (`/data` in Docker) | Directory holding `opensigweave.db`, `assets/`, and `backups/`. |
| `BRANDING_DIR` | No | `branding` (`/app/branding`) | Writable directory containing optional `logo.png`, `favicon.ico`, and `settings.json`. |
| `ENV_FILE_PATH` | No | `.env` | Path to `.env` for encrypted backup exports & bare-metal restores. |
| `GITHUB_TOKEN` | No | — | Optional GitHub PAT for higher API rate limits when checking updates. |
| `UPDATE_WEBHOOK_URL` / `UPDATE_WEBHOOK_TOKEN` | No | — | Optional external webhook/Watchtower endpoint for Docker update triggers (no Docker socket needed). |
| `AUTHENTIK_CA_BUNDLE` | No | — | Custom CA certificate path for internal Authentik TLS verification. |
| `AUTHENTIK_CACHE_TTL` | No | `300` | Seconds to cache Authentik user lookups (with stale fallback on error). |
| `SESSION_HTTPS_ONLY` | No | `true` | Enforce `Secure` flag on session cookies (`false` only for local HTTP dev). |
| `SESSION_MAX_AGE` | No | `28800` | Session cookie lifetime in seconds (8 hours default). |
| `ADMIN_GROUP` / `USER_GROUP` | No | `signature-admins` / `signature-users` | Authentik group names controlling portal roles. |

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
* **Hosted Images:** Upload logos under **Admin → Image Assets** and insert via **Insert Image** so outgoing messages use reliable HTTPS URLs instead of base64 data URIs.

---

## 🔄 Upgrading to v3.2.1

1. **Automated Schema Migration:** `migrations.py` automatically upgrades existing SQLite databases to schema **v5** (`delegated_access`, `asset_domains`, `app_settings`, `local_profiles`, asset metadata/edit params, and extended indexes) without data loss.
2. **Quill NBSP Template Normalization (`v3.2.1`):** Rich-text templates saved with HTML non-breaking spaces inside tokens (e.g., `{{&nbsp;first_name&nbsp;}}`) now render cleanly out of the box—existing database templates compile immediately without re-saving, and newly saved templates normalize tokens cleanly.
3. **Local Fallback Profiles (Non-Authentik Delegated Mailboxes):** Delegated/role addresses verified as absent from Authentik automatically show a `Local` badge and **Edit Local Profile** modal even when `allow_overrides` is disabled on the domain. If an address is later created in Authentik, Authentik takes priority and the dormant local profile automatically deactivates. Delegated accounts that exist in Authentik hide the profile edit button to avoid confusion.
4. **Bare-Metal Systemd Updater & Branding Permissions:** Run `sudo bash scripts/install-updater.sh` (or trigger an update from **Admin → Updates**) so `/etc/systemd/system/opensigweave.service.d/10-branding-rw.conf` ensures `ReadWritePaths` includes `branding/`, adds system tools to `PATH`, and auto-syncs `rspamd/opensigweave.lua` with `messagebus:syslog` ownership.
5. **Plus-Address Subaddress Handling (Optional):** Global Admins can enable `user+tag@domain` sender resolution under **Admin → Branding & Settings → Security & Upload Quotas** to resolve Authentik attributes (and optionally overrides/kill switches) from the base mailbox address.
6. **Docker Users:** Ensure your `./branding:/app/branding` volume mount is read-write (not `:ro`) so **Branding & Settings** edits and backup restores work cleanly, then pull `tylerhats/opensigweave:v3.2.1` (or `:latest`).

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

Released under the **GNU GPL v3.0** license — see [LICENSE](LICENSE).
