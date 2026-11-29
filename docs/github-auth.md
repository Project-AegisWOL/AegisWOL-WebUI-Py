# GitHub Authentication

WebUI.Py supports GitHub OAuth2 sign-in with PKCE (S256) and state verification. Scopes requested: `read:user user:email` — read-only profile data, nothing else. A plain OAuth App is sufficient; no GitHub App and no webhook.

## 1. Create the OAuth App

On GitHub: **Settings → Developer settings → OAuth Apps → New OAuth App**.

| Field | Value |
|---|---|
| Application name | anything, e.g. `AegisWOL WebUI` |
| Homepage URL | `server.public_base_url` |
| Authorization callback URL | `{server.public_base_url}/auth/github/callback` |

The callback path is fixed: `/auth/github/callback` under the public base URL. Keep the two in sync — a mismatched `public_base_url` produces `redirect_uri` errors on token exchange.

## 2. Configure WebUI.Py

Credentials come from environment variables, NOT and NEVER from `config.yaml`:

```yaml
auth:
  github_oauth:
    enabled: true
    # client_id / client_secret are read from env:
    #   AEGISWOL_WEBUI_GITHUB_CLIENT_ID
    #   AEGISWOL_WEBUI_GITHUB_CLIENT_SECRET
    # authorize/token/user API URLs default to github.com and rarely need changes
```

```bash
export AEGISWOL_WEBUI_GITHUB_CLIENT_ID="Iv1.xxxxxxxxxxxxxxxx"
export AEGISWOL_WEBUI_GITHUB_CLIENT_SECRET="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

With Docker Compose, add both variables to the service `environment:` list in `docker-compose.yml` (e.g. via `.env`: `AEGISWOL_WEBUI_GITHUB_CLIENT_ID=${AEGISWOL_WEBUI_GITHUB_CLIENT_ID}`), then recreate the container.

## 3. Registration modes

`auth.registration_mode` governs what a new GitHub identity may do:

| Mode | Behavior |
|---|---|
| `closed` | Only GitHub accounts already linked to a user can sign in. First-time GitHub logins are rejected. |
| `invite_only` | The GitHub register flow requires a valid invite code. |
| `open` | First GitHub sign-in auto-creates a local account with role `user`. |

Auto-created usernames are derived from the GitHub login (sanitized, max 32 chars); if taken, a suffix from the GitHub user ID is appended. The verified primary email is bound only when not already registered to another user.

## 4. Linking and unlinking

- **Link**: sign in with the local password, then use Settings → Linked Accounts. Linking requires an authenticated session; a GitHub account can link to at most one user.
- **Unlink**: from Settings. Blocked when it is the only remaining sign-in method and the account has no local password — set a password first.

## 5. CAPTCHA

When CAPTCHA is enabled, the `oauth_login` scope applies to GitHub sign-in and `register` to the GitHub register flow. Configure scopes in `config.yaml` or live in the admin panel — see [CAPTCHA](captcha.md).