# AegisWOL WebUI.Py

English · [简体中文](README.zh-CN.md)

Standalone Python web console for AegisWOL Server. Classic Material Design UI, independent multi-user accounts (local Argon2id passwords + GitHub OAuth2 with PKCE), AEAD-encrypted Admin Token Vault, bookmarked Wake-on-LAN devices, batch group wake, and automated failed task diagnostics.

## Requirements

Linux · Python 3.11+ (`venv`, `pip`) · `make`

## Quick Start

```sh
make setup
cp config.example.yaml config.yaml
chmod 0600 config.yaml
AEGISWOL_WEBUI_CONFIG_PATH=./config.yaml make dev
```

Open `http://127.0.0.1:8090/setup` on first launch to initialize the administrator account (public registration closes automatically afterward). For production use Docker Compose — see [Deployment](docs/deployment.md).

## Documentation

| Document | Scope |
|---|---|
| [Getting Started](docs/getting-started.md) | Local development, first launch, administrator setup |
| [Deployment](docs/deployment.md) | Docker Compose (recommended), reverse proxy, ports, recovery commands |
| [GitHub Authentication](docs/github-auth.md) | Creating the OAuth App, registration modes, linking rules |
| [CAPTCHA](docs/captcha.md) | Enable Turnstile, other providers, lockout recovery |
| [Development](docs/development.md) | Static checks, tests |

## Reference

[Compose file](docker-compose.yml) · [Configuration example](config.example.yaml) · [Nginx reference](deploy/nginx-webui.conf)

## License

MIT © 2026 Remik1r3n. See [LICENSE](LICENSE).

Bundled third-party assets retain their own terms; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
