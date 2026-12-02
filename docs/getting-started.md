# Getting Started

Commands run from the repository root unless stated otherwise. Requires Linux/POSIX, Python 3.11+ with `venv` and `pip`, and `make`.

## 1. Local development

```sh
make setup
cp config.example.yaml config.yaml
chmod 0600 config.yaml
AEGISWOL_WEBUI_CONFIG_PATH=./config.yaml make dev
```

Before starting, set `server.public_base_url` in `config.yaml` to the exact URL you will open below — for local dev that is `http://127.0.0.1:8090`. Plain HTTP also needs `security.secure_cookies: false`; turn it back on behind HTTPS.

`make setup` creates `.venv` and installs the package with dev extras. The config file must be mode `0600`; `check-config` and startup enforce this. On first start the service auto-generates a `0600` vault key (`security.vault_key_file`) that encrypts all stored server tokens. Stop with `Ctrl+C`.

## 2. First launch

Use a fresh WebUI data directory or Docker volume for the current database schema.

Open `http://127.0.0.1:8090/setup` to initialize the administrator account. Public registration closes automatically afterward; later accounts come from invite codes or an admin — see [Deployment](deployment.md#recovery-commands).

The default `bind_host: 127.0.0.1` serves loopback only. Put nginx in front before exposing the service — see [Deployment](deployment.md).

## 3. Add a server

Log in, then add the AegisWOL Server by its base URL. An **Admin Token** enables discovery, wake requests and task history for its granted gateways. Fill in the optional **Superadmin Token** to manage gateways and Admin Tokens. The WebUI encrypts both credentials independently.

For a fresh Server, add the connection with the Superadmin Token alone. Open **Router Nodes** and register a gateway, then copy the generated configuration to it. On the connection card, open **Admin Tokens**, select **Issue Admin Token**, and choose the gateway in the dialog. Copy the issued token. To enable wake and task features, edit the connection and enter it in the **Admin Token** field.

Deleting a node revokes its PSK and removes its grants. Saved devices can be edited to use a different node.

## 4. GitHub sign-in

Optional. See [GitHub Authentication](github-auth.md).

## 5. Production

Use Docker Compose — see [Deployment](deployment.md).
