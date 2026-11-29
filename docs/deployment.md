# Deployment

## Docker Compose (recommended)

The included [`docker-compose.yml`](../docker-compose.yml) is the recommended way to run WebUI. Prepare the private config mount once, then start the stack.

```sh
./scripts/compose-init.sh
# edit config.yaml (at minimum server.public_base_url)
docker compose up -d --build
```

`compose-init.sh` is idempotent. It copies [`config.example.yaml`](../config.example.yaml) to `config.yaml` with `0600` when the file is missing, then fixes ownership to UID `10001` from inside the image — both the config file and the `aegiswol_webui_data` volume. The one-off chown runs as root with `CAP_CHOWN` and `CAP_DAC_READ_SEARCH`, so it works with rootless/UID-remapped Docker and rootful CI runners alike. The running service stays non-root, read-only and capability-free, and mounts the config file read-only. When upgrading an older stack, stop it before running the script once so its data volume can be re-owned to `10001`.

After the first run `config.yaml` is owned by UID `10001` on the host. Edit it as root (or take ownership temporarily), keep it `0600`/`0400`, and re-run `./scripts/compose-init.sh` afterwards to restore the container-side owner. Do not loosen the mode: the app refuses anything else.

It publishes `127.0.0.1:8090:8090` on the host. The compose file appends `serve --host 0.0.0.0` to the image entrypoint so uvicorn listens on the container's `eth0`; the `bind_host: 127.0.0.1` default in `config.yaml` stays safe for bare-metal installs. When running the image without compose, pass `--host 0.0.0.0` to the `serve` command yourself. The container has a healthcheck against `/healthz`.

8090 is only a default. If it is already taken on the host, put e.g. `AEGISWOL_WEBUI_PORT=18090` in a `.env` next to `docker-compose.yml`; compose then uses it for the published port, `serve --port` and the healthcheck. Update the `proxy_pass` target in [`deploy/nginx-webui.conf`](../deploy/nginx-webui.conf) to match. Do not bind it to the same port as the AegisWOL Server.

Compose loads **every** variable from `.env` into the container; see [`.env.example`](../.env.example) for the supported names.

Data (SQLite database and vault key) lives in the `aegiswol_webui_data` volume.

For a custom favicon, put the icon file in that volume (`/var/lib/aegiswol-webui` in the container) and set `ui.favicon_url` to `@filename` in `config.yaml`:

```yaml
ui:
  favicon_url: "@favicon.png"
```

Find the host-side path with `docker volume inspect aegiswol_webui_data --format '{{.Mountpoint}}'` and make the file readable by UID `10001`. Only a bare filename is accepted. An external `http(s)://` URL also works if you prefer hosting the icon elsewhere.

## Reverse proxy

Use [`deploy/nginx-webui.conf`](../deploy/nginx-webui.conf) as the reference. Two settings matter:

- `proxy_buffering off` — the `EXPIRED` task diagnostics assume an unbuffered proxy; leaving it on reproduces the "lost receipt" symptom the UI asks you to check for.
- `server.trusted_proxies` must contain the TCP peer address of nginx. When nginx runs in another container or host, add that CIDR (e.g. `172.18.0.0/16`), otherwise `X-Forwarded-For` is ignored and all users share one login rate-limit bucket and one audit IP.

`security.require_origin_header` defaults to `false` so scripted clients can POST the auth forms without `Origin`/`Referer`. Enable it only for browser-only deployments.

## Recovery commands

Recovery commands (`create-admin`, `create-invite`, `disable-captcha`, `rotate-vault-key`) open the same SQLite file and take its `flock`. Stop the running service before executing them, or run them in a one-off container with the data volume mounted while the main container is stopped.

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
