# CAPTCHA

Optional. Protects login and registration by default. Example below uses Cloudflare Turnstile.

## Enable

1. Create a Turnstile widget in Cloudflare. Copy the Site Key and Secret Key.
2. Set the keys as environment variables:

```bash
export AEGISWOL_WEBUI_CAPTCHA_SITE_KEY="0x..."
export AEGISWOL_WEBUI_CAPTCHA_SECRET_KEY="..."
```

With Docker Compose, put both variables in `.env` next to `docker-compose.yml`; Compose passes every `.env` variable into the container.

3. Add to `config.yaml`:

```yaml
auth:
  captcha:
    enabled: true
    provider: turnstile
    scopes: [login, register]
```

4. Restart and check `/login`: the widget appears and sign-in succeeds.

## Notes

- Other providers: set `provider` to `recaptcha_v2`, `recaptcha_v3`, `hcaptcha`, or `cap`. Cap also needs `api_endpoint`. The same env vars hold the keys.
- Extra scopes: `oauth_login`, `setup`, `password_change`.
- `/admin` → CAPTCHA changes the same settings live; saved values override `config.yaml`. Secret is write-only, leave blank to keep it.
- Locked out? Stop the service and run `aegiswol-webui disable-captcha --config ./config.yaml`.

See [`config.example.yaml`](../config.example.yaml) for all keys.
