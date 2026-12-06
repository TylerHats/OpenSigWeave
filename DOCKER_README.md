# OpenSigWeave

**OpenSigWeave** is a self-hosted, centralized email signature gateway that bridges **Authentik** and **Rspamd / Mailcow**, injecting live-attribute HTML and plain-text signatures (plus optional domain-wide footers) seamlessly at the mail server.

This repository hosts the official multi-architecture Docker image (`linux/amd64` and `linux/arm64`) for OpenSigWeave.

---

## Available Tags

* `tylerhats/opensigweave:latest` — Latest stable release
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
| `AUTHENTIK_CACHE_TTL` | No | `300` | Authentik attribute cache TTL in seconds. |
| `SESSION_HTTPS_ONLY` | No | `true` | Set `false` only for local non-HTTPS testing. |
| `ADMIN_GROUP` / `USER_GROUP` | No | `signature-admins` / `signature-users` | Authentik groups governing portal access. |

---

## Rspamd / Mailcow Integration & Documentation

OpenSigWeave includes a companion Rspamd Lua plugin (`rspamd/opensigweave.lua`) and example configuration (`rspamd/opensigweave.conf.example`) for Mailcow.

For full setup guides (Nginx reverse proxy, Authentik configuration, Mailcow Rspamd Lua setup, conditional template syntax, and upgrading from v2.x), visit the GitHub repository:

* [GitHub Repository & Full Documentation](https://github.com/TylerHats/OpenSigWeave)
* [Release v3.2.1 Notes](https://github.com/TylerHats/OpenSigWeave/releases/tag/v3.2.1)
