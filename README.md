# AegisWOL WebUI.Py

English | [简体中文](README.zh-CN.md)

**AegisWOL WebUI.Py** is a standalone Python web console for controlling AegisWOL Server. It features a **Classic Material Design** interface, an independent multi-user account system (local Argon2id passwords + GitHub OAuth2 with PKCE), an AEAD-encrypted Admin Token Vault, bookmarked Wake-on-LAN devices, batch group wake, and automated failed task diagnostics.

## Quickstart

```bash
# 1. Setup virtualenv & dependencies
make setup

# 2. Prepare configuration ( enforces 0600 permissions )
cp config.example.yaml config.yaml
chmod 0600 config.yaml

# 3. Validate config & start server (auto-generates 0600 vault.key on first start)
AEGISWOL_WEBUI_CONFIG_PATH=./config.yaml make dev
```

Open `http://127.0.0.1:8090/setup` on first launch to initialize the administrator account (public registration automatically closes afterward).

## CLI Commands

```bash
# Validate config.yaml and 0600 file permissions
aegiswol-webui check-config --config ./config.yaml

# Generate a 32-byte Base64 Vault Master Key
aegiswol-webui gen-vault-key

# Create an admin user via CLI (password from environment is recommended;
# --password still works but leaks into shell history / ps output)
AEGISWOL_WEBUI_ADMIN_PASSWORD='YourStrongPassword123' \
  aegiswol-webui create-admin --config ./config.yaml --username admin
# Alternative: pipe via stdin, or omit all password options for an interactive prompt
printf '%s' 'YourStrongPassword123' | aegiswol-webui create-admin --config ./config.yaml --username admin

# Generate an invite code for family members
aegiswol-webui create-invite --config ./config.yaml --max-uses 1 --ttl-hours 72 --note "Family"

# Rotate Vault Master Key and re-encrypt all stored server tokens (and stored CAPTCHA secret)
aegiswol-webui rotate-vault-key --config ./config.yaml

# Disable CAPTCHA in SQLite (admin lockout recovery)
aegiswol-webui disable-captcha --config ./config.yaml
```

## Development & Verification

```bash
make check   # Runs ruff check, ruff format --check, mypy --strict, and pytest
```

## Deployment

### Docker Compose (recommended)

The included [`docker-compose.yml`](docker-compose.yml) is the recommended way to
run WebUI. Create `config.yaml` before the first build.

```bash
cp config.example.yaml config.yaml
chmod 0600 config.yaml
docker compose up -d --build
```

Edit `config.yaml` (at minimum `server.public_base_url`) before exposing the
service. The compose service runs as a non-root user, so the bind-mounted file
must also be owned by (or readable to) that user; `sudo chown` it if startup
reports a permission error.

It publishes `127.0.0.1:8090:8090` on the host. The compose file appends `serve --host 0.0.0.0` to the image entrypoint so uvicorn listens on the container's `eth0`; the `bind_host: 127.0.0.1` default in
`config.yaml` stays safe for bare-metal installs. When running the image without
compose, pass `--host 0.0.0.0` to the `serve` command yourself. The container has a healthcheck against `/healthz`.

8090 is only a default. If it is already taken on the host, put e.g. `AEGISWOL_WEBUI_PORT=18090` in a `.env` next to `docker-compose.yml`; compose then uses it for the published port, `serve --port` and the healthcheck. Update the `proxy_pass` target in `deploy/nginx-webui.conf` to match.

Recovery commands (`create-admin`, `create-invite`, `disable-captcha`,
`rotate-vault-key`) open the same SQLite file and take its `flock`. Stop the
running service before executing them, or run them in a one-off container with
the data volume mounted while the main container is stopped.

### Reverse proxy

Use `deploy/nginx-webui.conf` as the reference. Two settings matter:

- `proxy_buffering off` — the `EXPIRED` task diagnostics assume an unbuffered
  proxy; leaving it on reproduces the "lost receipt" symptom the UI asks you to
  check for.
- `server.trusted_proxies` must contain the TCP peer address of nginx. When nginx
  runs in another container or host, add that CIDR (e.g. `172.18.0.0/16`),
  otherwise `X-Forwarded-For` is ignored and all users share one login
  rate-limit bucket and one audit IP.

`security.require_origin_header` defaults to `false` so scripted clients can POST
the auth forms without `Origin`/`Referer`. Enable it only for browser-only deployments.

## License

MIT © 2026 Remik1r3n. See [LICENSE](LICENSE).

Bundled third-party assets retain their own terms; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
