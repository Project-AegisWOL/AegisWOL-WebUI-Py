# Documentation

| Document | Scope |
|---|---|
| [Getting Started](getting-started.md) | Local development, first launch, administrator setup |
| [Deployment](deployment.md) | Docker Compose (recommended), reverse proxy, ports, recovery commands |
| [GitHub Authentication](github-auth.md) | Creating the OAuth App, registration modes, linking rules |
| [CAPTCHA](captcha.md) | Enable Turnstile, other providers, lockout recovery |
| [Development](development.md) | Static checks, tests |

## Sources of Truth

- [`config.example.yaml`](../config.example.yaml) — configuration keys and defaults.
- [`docker-compose.yml`](../docker-compose.yml) — recommended deployment.
- [`deploy/nginx-webui.conf`](../deploy/nginx-webui.conf) — reference reverse proxy.
- [`src/aegiswol_webui/`](../src/aegiswol_webui/) — implementation.
