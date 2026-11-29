# Getting Started

Commands run from the repository root unless stated otherwise. Requires Linux/POSIX, Python 3.11+ with `venv` and `pip`, and `make`.

## 1. Local development

```sh
make setup
cp config.example.yaml config.yaml
chmod 0600 config.yaml
AEGISWOL_WEBUI_CONFIG_PATH=./config.yaml make dev
```

`make setup` creates `.venv` and installs the package with dev extras. The config file must be mode `0600`; `check-config` and startup enforce this. On first start the service auto-generates a `0600` vault key (`security.vault_key_file`) that encrypts all stored server tokens. Stop with `Ctrl+C`.

## 2. First launch

Use a fresh WebUI data directory or Docker volume for the current database schema. Existing deployments must recreate their WebUI accounts and Server connections when switching from an earlier schema.

Open `http://127.0.0.1:8090/setup` to initialize the administrator account. Public registration closes automatically afterward; later accounts come from invite codes or an admin — see [Deployment](deployment.md#recovery-commands).

The default `bind_host: 127.0.0.1` serves loopback only. Put nginx in front before exposing the service — see [Deployment](deployment.md).

## 3. Add a server

Log in, then register the AegisWOL Server by its base URL and Admin Token. The token is stored AEAD-encrypted in the vault; it never appears in config or logs.

On **Router Nodes**, administrators can add or delete clients on Server connections they own. Copy the generated configuration to the router when it appears. Deleting a node revokes its PSK immediately. Saved devices and wake history remain available, and devices can be edited to use another node.

## 4. GitHub sign-in

Optional. See [GitHub Authentication](github-auth.md).

## 5. Production

Use Docker Compose — see [Deployment](deployment.md).
