"""End-to-end tests for AegisWOL WebUI.Py: setup, servers, devices, wake, batch wake, quick wake, export/import, and CLI."""

from __future__ import annotations

import json
import os
import re
import uuid
from html import escape, unescape
from pathlib import Path

import httpx
import yaml

from aegiswol_webui.app import create_app
from aegiswol_webui.auth.sessions import (
    LOCALE_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    derive_csrf_token,
    generate_opaque_token,
)
from aegiswol_webui.cli import main as cli_main
from aegiswol_webui.config import (
    AppConfig,
    AuthConfig,
    EgressConfig,
    SecurityConfig,
    ServerConfig,
    UIConfig,
)
from aegiswol_webui.crypto.passwords import PasswordHasher
from aegiswol_webui.crypto.vault import generate_vault_key_b64, parse_master_key

FAST_HASHER = PasswordHasher(memory_cost=8192, iterations=1, lanes=1)


def _mock_aegis_server_transport() -> tuple[httpx.MockTransport, list[dict[str, object]]]:
    woken_requests: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/readyz":
            return httpx.Response(200, json={"status": "ready"})
        if request.headers.get("authorization") != "Bearer secret-aegis-admin-token-0001":
            return httpx.Response(
                401,
                json={"error": {"code": "unauthorized", "message": "authentication failed"}},
            )
        if request.url.path == "/api/v1/admin/clients":
            return httpx.Response(
                200,
                json={
                    "clients": [
                        {
                            "client_id": "home-router-01",
                            "description": "Living Room OpenWrt",
                            "etag": '"00000000000000000000000000000000"',
                            "online": True,
                            "poll_in_progress": True,
                            "last_seen_at": "2026-11-26T12:00:00Z",
                            "last_ip": "192.168.1.1",
                            "pending_task_count": 0,
                        }
                    ]
                },
            )
        if request.url.path == "/api/v1/admin/wake":
            payload = json.loads(request.content.decode("utf-8"))
            woken_requests.append(payload)
            tid = f"task-{len(woken_requests)}"
            return httpx.Response(
                202,
                json={
                    "task_id": tid,
                    "client_id": payload["client_id"],
                    "mac": payload["mac"],
                    "broadcast_ipv4": payload["broadcast_ipv4"],
                    "port": payload["port"],
                    "status": "PENDING",
                    "attempt_count": 0,
                    "created_at": "2026-11-26T12:00:00Z",
                    "expires_at": "2026-11-26T12:01:00Z",
                    "client_online": True,
                },
            )
        if request.url.path.startswith("/api/v1/admin/tasks/"):
            tid = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(
                200,
                json={
                    "task_id": tid,
                    "client_id": "home-router-01",
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "broadcast_ipv4": "192.168.1.255",
                    "port": 9,
                    "status": "ACKED",
                    "attempt_count": 1,
                    "created_at": "2026-11-26T12:00:00Z",
                    "expires_at": "2026-11-26T12:01:00Z",
                    "last_dispatched_at": "2026-11-26T12:00:01Z",
                    "acked_at": "2026-11-26T12:00:02Z",
                    "late_ack_at": None,
                    "last_failure_code": None,
                },
            )
        if request.url.path == "/api/v1/admin/tasks":
            return httpx.Response(
                200,
                json={
                    "tasks": [
                        {
                            "task_id": "task-1",
                            "client_id": "home-router-01",
                            "mac": "aa:bb:cc:dd:ee:ff",
                            "broadcast_ipv4": "192.168.1.255",
                            "port": 9,
                            "status": "ACKED",
                            "attempt_count": 1,
                            "created_at": "2026-11-26T12:00:00Z",
                            "expires_at": "2026-11-26T12:01:00Z",
                            "acked_at": "2026-11-26T12:00:02Z",
                        }
                    ],
                    "next_cursor": None,
                },
            )
        return httpx.Response(404)

    return httpx.MockTransport(handler), woken_requests


async def test_full_webui_workflow_and_token_isolation(tmp_path: Path) -> None:
    key = parse_master_key(generate_vault_key_b64())
    cfg = AppConfig(
        server=ServerConfig(
            bind_host="127.0.0.1",
            port=8090,
            public_base_url="http://testserver",
            data_dir=tmp_path / "data",
        ),
        security=SecurityConfig(
            vault_key_file=tmp_path / "vault.key",
            secure_cookies=False,
        ),
        auth=AuthConfig(registration_mode="closed", min_password_length=10),
        egress=EgressConfig(mode="homelab", allow_private_networks=True),
        ui=UIConfig(),
        trusted_proxy_networks=(),
        vault_primary_key_id="v1",
        vault_keyring={"v1": key},
    )
    mock_transport, woken_requests = _mock_aegis_server_transport()
    app = create_app(cfg, password_hasher=FAST_HASHER, aegis_transport=mock_transport)

    async with app.router.lifespan_context(app):
        state = app.state.webui
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as client:
            # 1. Health & Vendored MDUI / HTMX / Alpine.js Static Assets
            assert (await client.get("/healthz")).status_code == 200
            assert (await client.get("/readyz")).status_code == 200
            assert (await client.get("/static/app.css")).status_code == 200
            assert (await client.get("/static/vendor/htmx.min.js")).status_code == 200
            assert (await client.get("/static/vendor/alpine.min.js")).status_code == 200
            assert (await client.get("/static/vendor/css/mdui.min.css")).status_code == 200

            # 2. First-run redirects to /setup
            r_home = await client.get("/")
            assert r_home.status_code == 303
            assert r_home.headers["location"] == "/setup"

            # 3. Complete /setup
            user_agent = f"Mozilla/5.0 {'x' * 300} <client> Tail/1.0"
            r_setup = await client.post(
                "/setup",
                headers={"User-Agent": user_agent},
                data={
                    "username": "homelab_admin",
                    "display_name": "Homelab Admin",
                    "email": "admin@home.arpa",
                    "password": "VeryStrongPassword123!",
                },
            )
            assert r_setup.status_code == 303
            raw_cookie = r_setup.cookies.get(SESSION_COOKIE_NAME)
            assert raw_cookie
            client.cookies.set(SESSION_COOKIE_NAME, raw_cookie)

            sess_pair = await state.repo.get_active_session_by_token(raw_cookie)
            assert sess_pair is not None
            sess, admin_user = sess_pair
            assert sess.user_agent == user_agent
            csrf = derive_csrf_token(sess.csrf_secret, sess.id)

            # 4. Missing CSRF token on mutating POST must return 403
            r_no_csrf = await client.post(
                "/servers/create",
                data={
                    "name": "Home Server",
                    "base_url": "https://192.168.1.10:8443",
                    "admin_token": "secret-aegis-admin-token-0001",
                },
            )
            assert r_no_csrf.status_code == 403

            # 5. Create AegisWOL Server connection with valid CSRF
            raw_admin_token = "secret-aegis-admin-token-0001"
            r_srv = await client.post(
                "/servers/create",
                data={
                    "csrf_token": csrf,
                    "name": "Home AegisWOL",
                    "base_url": "https://192.168.1.10:8443",
                    "admin_token": raw_admin_token,
                    "default_ttl_seconds": "60",
                    "tls_verify": "1",
                    "is_default": "1",
                },
            )
            assert r_srv.status_code == 303
            servers = await state.repo.list_user_servers(admin_user.id)
            assert len(servers) == 1
            srv = servers[0]

            r_srv_page = await client.get("/servers")
            assert r_srv_page.status_code == 200
            assert raw_admin_token not in r_srv_page.text
            assert "•••• 0001" in r_srv_page.text
            assert srv.admin_token_hint is not None
            assert srv.admin_token_hint not in r_srv_page.text
            assert re.search(
                r'class="mdui-typo-caption-opacity" title="[^"]+">[0-9a-f]{6}</span>',
                r_srv_page.text,
            )

            # 6. Test Connection endpoint via HTMX (partial response + HX-Trigger toast)
            r_test = await client.post(
                f"/servers/{srv.id}/test",
                headers={"HX-Request": "true", "X-CSRF-Token": csrf},
            )
            assert r_test.status_code == 200
            assert "HX-Trigger" in r_test.headers
            assert "aw-badge-ok" in r_test.text

            # 7. Create two devices in group "NAS-Cluster"
            for idx, mac in enumerate(("AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"), start=1):
                r_dev = await client.post(
                    "/devices/create",
                    data={
                        "csrf_token": csrf,
                        "server_id": srv.id,
                        "client_id": "home-router-01",
                        "name": f"Synology-{idx}",
                        "mac": mac,
                        "broadcast_ipv4": "192.168.1.255",
                        "port": "9",
                        "group_name": "NAS-Cluster",
                        "icon": "storage",
                        "is_favorite": "1",
                    },
                )
                assert r_dev.status_code == 303

            devices = await state.repo.list_user_devices(admin_user.id)
            assert len(devices) == 2

            # 8. Single device Wake via HTMX (zero reload, returns live-polling task widget)
            r_wake = await client.post(
                f"/devices/{devices[0].id}/wake",
                headers={"HX-Request": "true", "X-CSRF-Token": csrf},
            )
            assert r_wake.status_code == 200
            assert 'hx-trigger="every 1.5s"' in r_wake.text
            assert '<span class="aw-badge aw-badge-warn">Pending</span>' in r_wake.text
            assert len(woken_requests) == 1
            assert woken_requests[0]["mac"] == "aa:bb:cc:dd:ee:01"

            r_poll = await client.get(f"/ui/tasks/{srv.id}/task-1/poll")
            acknowledged_badge = '<span class="aw-badge aw-badge-ok">Acknowledged</span>'
            assert r_poll.status_code == 200
            assert acknowledged_badge in r_poll.text
            assert 'hx-trigger="every 1.5s"' not in r_poll.text
            r_tasks_zh = await client.get("/tasks")
            assert r_tasks_zh.status_code == 200
            assert '<html lang="zh-CN">' in r_tasks_zh.text
            assert r_tasks_zh.text.count(acknowledged_badge) == 2
            assert f"<td>{acknowledged_badge}</td>" in r_tasks_zh.text

            # 9. Batch Wake by Group ("NAS-Cluster") wakes both devices concurrently
            r_batch = await client.post(
                "/devices/batch-wake",
                data={"csrf_token": csrf, "group_name": "NAS-Cluster"},
            )
            assert r_batch.status_code == 303
            assert len(woken_requests) == 3

            # 10. Quick Wake (ad-hoc wake without bookmarking)
            r_quick = await client.post(
                "/devices/quick-wake",
                data={
                    "csrf_token": csrf,
                    "server_id": srv.id,
                    "client_id": "home-router-01",
                    "mac": "12:34:56:78:9A:BC",
                    "broadcast_ipv4": "192.168.1.255",
                    "port": "9",
                },
            )
            assert r_quick.status_code == 303
            assert len(woken_requests) == 4
            assert woken_requests[-1]["mac"] == "12:34:56:78:9a:bc"

            # 11. Export devices JSON (strictly no token!) & re-import
            r_exp = await client.get("/devices/export.json")
            assert r_exp.status_code == 200
            assert raw_admin_token not in r_exp.text
            exp_data = r_exp.json()
            assert len(exp_data["devices"]) == 2

            r_imp = await client.post(
                "/devices/import",
                data={
                    "csrf_token": csrf,
                    "server_id": srv.id,
                    "json_payload": json.dumps(
                        {
                            "devices": [
                                {
                                    "name": "Imported Workstation",
                                    "client_id": "home-router-01",
                                    "mac": "10:20:30:40:50:60",
                                    "broadcast_ipv4": "192.168.1.255",
                                    "port": 9,
                                }
                            ]
                        }
                    ),
                },
            )
            assert r_imp.status_code == 303
            assert len(await state.repo.list_user_devices(admin_user.id)) == 3

            # 12. Appearance is rendered by the server: no shell swapping, no optimistic patches
            assert admin_user.theme_preference == "system"
            r_home_page = await client.get("/")
            assert r_home_page.headers["cache-control"] == "no-store"
            r_home_html = r_home_page.text
            assert 'data-theme="system"' in r_home_html
            assert 'data-palette="pink"' in r_home_html
            assert 'id="main-content"' in r_home_html
            assert '"historyCacheSize": 0' in r_home_html
            assert '"refreshOnHistoryMiss": true' in r_home_html
            assert 'action="/settings/quick-theme"' in r_home_html
            assert 'href="/?lang=en-US"' in r_home_html
            assert "applyPalette(" not in r_home_html and "cycleTheme(" not in r_home_html

            # Switch instance palette via a normal form POST and verify an invalid id is rejected
            r_pal = await client.post(
                "/admin/palette",
                data={"csrf_token": csrf, "ui_palette": "violet"},
            )
            assert r_pal.status_code == 303
            assert 'data-palette="violet"' in (await client.get("/")).text
            r_bad_pal = await client.post(
                "/admin/palette",
                data={"ui_palette": "deep-orange"},
                headers={"HX-Request": "true", "X-CSRF-Token": csrf},
            )
            assert r_bad_pal.status_code == 204 and r_bad_pal.headers.get("X-AW-Error") == "1"
            assert 'data-palette="violet"' in (await client.get("/")).text

            # AppBar button cycles the stored preference and returns to the current page
            r_qt = await client.post(
                "/settings/quick-theme",
                data={"csrf_token": csrf, "return_to": "/tasks"},
            )
            assert r_qt.status_code == 303 and r_qt.headers["location"] == "/tasks"
            assert 'data-theme="dark"' in (await client.get("/")).text

            # Language switch is a plain link; it changes the current page and a
            # cookie only. A GET must not mutate the stored user profile.
            r_lang = await client.get("/settings?lang=en-US")
            assert '<html lang="en-US">' in r_lang.text
            assert 'value="en-US" selected' in r_lang.text
            assert client.cookies.get(LOCALE_COOKIE_NAME) == "en-US"
            refreshed = await state.repo.get_user_by_id(admin_user.id)
            assert refreshed is not None
            assert refreshed.locale_preference == "zh-CN"
            assert refreshed.theme_preference == "dark"

            r_routers = await client.get("/routers")
            assert r_routers.status_code == 200
            assert "2026-11-26 12:00:00 UTC" in r_routers.text
            assert 'datetime="2026-11-26T12:00:00Z" data-aw-time' in r_routers.text

            r_tasks = await client.get("/tasks")
            assert r_tasks.status_code == 200
            assert "2026-11-26 12:00:00 UTC" in r_tasks.text
            assert 'datetime="2026-11-26T12:00:00Z" data-aw-time' in r_tasks.text
            assert r_tasks.text.count(acknowledged_badge) == 2
            assert f"<td>{acknowledged_badge}</td>" in r_tasks.text
            r_settings = await client.get("/settings")
            assert r_settings.status_code == 200
            assert '<details class="aw-session-agent" data-aw-copy>' in r_settings.text
            assert (
                f'<div class="aw-session-agent-value mono" data-aw-copy-source>{escape(user_agent)}</div>'
                in r_settings.text
            )
            # Prefilled MDUI floating labels must be lifted server-side, not only by JS.
            assert re.search(
                r'class="[^"]*mdui-textfield-not-empty[^"]*"[^>]*>\s*'
                r'<label class="mdui-textfield-label">Display Name</label>\s*'
                r'<input[^>]*name="display_name" value="Homelab Admin"',
                r_settings.text,
            )
            assert (await client.get("/admin")).status_code == 200


async def test_router_management_permissions_and_credentials(tmp_path: Path) -> None:
    cfg = AppConfig(
        server=ServerConfig(public_base_url="http://testserver", data_dir=tmp_path / "data"),
        security=SecurityConfig(vault_key_file=tmp_path / "vault.key", secure_cookies=False),
        auth=AuthConfig(),
        egress=EgressConfig(mode="homelab", allow_private_networks=True),
        ui=UIConfig(),
        trusted_proxy_networks=(),
        vault_primary_key_id="v1",
        vault_keyring={"v1": parse_master_key(generate_vault_key_b64())},
    )
    psk = generate_vault_key_b64()
    token = generate_opaque_token()
    etag = f'"{uuid.uuid4().hex}"'
    base_url = "https://192.168.1.10/relay"
    upstream_path = "/relay/api/v1/superadmin/clients"
    admin_path = "/relay/api/v1/admin/clients"
    root_token = generate_opaque_token()
    writes = []
    nodes: dict[str, dict[str, str]] = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        is_daily = request.url.path == admin_path
        assert request.headers["authorization"] == f"Bearer {token if is_daily else root_token}"
        if request.method == "GET":
            assert request.url.path in {upstream_path, admin_path}
            return httpx.Response(200, json={"clients": list(nodes.values())})
        writes.append(request.method)
        if request.method == "POST":
            assert request.url.path == upstream_path
            data = json.loads(request.content)
            cid = data["client_id"]
            if cid in nodes:
                return httpx.Response(
                    409, json={"error": {"code": "client_already_exists", "message": psk}}
                )
            nodes[cid] = {**data, "psk": psk, "etag": etag}
            return httpx.Response(201, json=nodes[cid])
        assert request.method == "DELETE" and request.url.path == f"{upstream_path}/gateway"
        if request.headers["if-match"] != etag:
            return httpx.Response(412, json={"error": {"code": "client_changed"}})
        del nodes["gateway"]
        return httpx.Response(204)

    app = create_app(cfg, aegis_transport=httpx.MockTransport(upstream))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        state = app.state.webui
        accounts = {}
        for role in ("admin", "user"):
            user = await state.repo.create_user(
                username=role,
                display_name=role,
                password_hash=None,
                role=role,
                locale_preference="en-US",
            )
            sid = str(uuid.uuid4())
            encrypted, kid, hint = state.vault.encrypt_token(token, user_id=user.id, server_id=sid)
            superadmin = (
                state.vault.encrypt_token(
                    root_token, user_id=user.id, server_id=sid, field_name="superadmin_token"
                )
                if role == "admin"
                else (None, None, None)
            )
            await state.repo.create_server(
                server_id=sid,
                user_id=user.id,
                name="Home",
                base_url=base_url,
                admin_token_enc=encrypted,
                admin_token_key_id=kid,
                admin_token_hint=hint,
                superadmin_credential=superadmin,
            )
            cookie = generate_opaque_token()
            session = await state.repo.create_session(
                user_id=user.id,
                raw_token=cookie,
                csrf_secret=generate_opaque_token(),
                ip_address="127.0.0.1",
                user_agent="test",
                ttl_hours=1,
            )
            headers = {
                "HX-Request": "true",
                "X-CSRF-Token": derive_csrf_token(session.csrf_secret, session.id),
            }
            accounts[role] = (user, sid, cookie, headers)

        admin, sid, cookie, headers = accounts["admin"]
        _, other_sid, other_cookie, other_headers = accounts["user"]
        form = {"client_id": "gateway", "description": "Home OpenWrt", "server_url": base_url}
        client.cookies.set(SESSION_COOKIE_NAME, cookie)
        assert (await client.post(f"/routers/{sid}/create", data=form)).status_code == 403
        assert (await client.delete(f"/routers/{sid}/gateway")).status_code == 403
        assert (
            await client.post(f"/routers/{other_sid}/create", data=form, headers=headers)
        ).status_code == 404
        assert (
            await client.delete(f"/routers/{other_sid}/gateway", headers=headers)
        ).status_code == 404
        assert writes == []
        assert f"/routers/{sid}/create" in (await client.get("/routers")).text
        moved = await client.post(
            f"/routers/{sid}/create",
            data={**form, "server_url": "https://192.168.1.20"},
            headers=headers,
        )
        assert moved.status_code == 412 and writes == []

        created = await client.post(f"/routers/{sid}/create", data=form, headers=headers)
        assert created.status_code == 201
        assert created.headers["cache-control"] == "no-store"
        assert created.headers["hx-trigger-after-swap"] == "routersChanged"
        assert 'hx-history="false"' in created.text
        assert "data-aw-copy-source" in created.text and "Copy configuration" in created.text
        assert f"server_url = {base_url}\nclient_id = gateway\npsk = {psk}" in created.text
        assert token not in created.text and root_token not in created.text
        duplicate = await client.post(f"/routers/{sid}/create", data=form, headers=headers)
        assert duplicate.status_code == 409
        assert "already registered" in duplicate.headers["hx-trigger"]
        assert psk not in duplicate.headers["hx-trigger"]
        page = await client.get("/routers")
        assert f'hx-delete="/routers/{sid}/gateway"' in page.text
        assert "If-Match" in page.text and etag.strip('"') in page.text
        assert "hx-confirm=" in page.text and psk not in page.text
        listed = await client.get(f"/api/ui/servers/{sid}/routers-json")
        assert listed.status_code == 200 and psk not in listed.text
        assert "etag" not in listed.json()["clients"][0]

        client.cookies.set(SESSION_COOKIE_NAME, other_cookie)
        page = await client.get("/routers")
        assert "gateway" in page.text and "hx-delete=" not in page.text
        assert f"/routers/{other_sid}/create" not in page.text
        assert (
            await client.post(f"/routers/{other_sid}/create", data=form, headers=other_headers)
        ).status_code == 403
        assert (
            await client.delete(f"/routers/{other_sid}/gateway", headers=other_headers)
        ).status_code == 403
        assert writes == ["POST", "POST"]

        device = await state.repo.create_device(
            user_id=admin.id,
            server_id=sid,
            client_id="gateway",
            name="NAS",
            icon="storage",
            mac="02:00:00:00:00:01",
            broadcast_ipv4="192.168.1.255",
        )
        client.cookies.set(SESSION_COOKIE_NAME, cookie)
        unconditioned = await client.delete(f"/routers/{sid}/gateway", headers=headers)
        assert unconditioned.status_code == 428 and writes == ["POST", "POST"]
        stale = await client.delete(
            f"/routers/{sid}/gateway", headers={**headers, "If-Match": f'"{uuid.uuid4().hex}"'}
        )
        assert stale.status_code == 412 and "gateway" in nodes
        deleted = await client.delete(
            f"/routers/{sid}/gateway", headers={**headers, "If-Match": etag}
        )
        assert deleted.status_code == 204 and "routersChanged" in deleted.headers["hx-trigger"]
        assert "gateway" not in (await client.get("/routers")).text
        assert await state.repo.get_user_device(admin.id, device.id) == device


def test_cli_commands_and_vault_rotation(tmp_path: Path, monkeypatch: object) -> None:
    # Place test data_dir outside /tmp check by using a workspace-local temporary dir or patching _check_not_temp_dir
    import aegiswol_webui.config as cfg_mod

    monkeypatch.setattr(cfg_mod, "_check_not_temp_dir", lambda *a, **kw: None)  # type: ignore[attr-defined]

    cfg_path = tmp_path / "config.yaml"
    data_dir = tmp_path / "webui_data"
    vault_file = tmp_path / "vault.key"
    cfg_dict = {
        "server": {
            "bind_host": "127.0.0.1",
            "port": 8090,
            "public_base_url": "https://wol-ui.example.com",
            "data_dir": str(data_dir),
        },
        "security": {
            "vault_key_file": str(vault_file),
        },
    }
    cfg_path.write_text(yaml.safe_dump(cfg_dict), encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    assert cli_main(["gen-vault-key"]) == 0
    assert cli_main(["check-config", "--config", str(cfg_path)]) == 0
    assert (
        cli_main(
            [
                "create-admin",
                "--config",
                str(cfg_path),
                "--username",
                "cli_admin",
                "--password",
                "CliStrongPassword123!",
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "create-invite",
                "--config",
                str(cfg_path),
                "--max-uses",
                "2",
                "--note",
                "CLI invite",
            ]
        )
        == 0
    )
    assert cli_main(["rotate-vault-key", "--config", str(cfg_path)]) == 0


async def test_bugfix_regressions_xss_filters_polling_import_and_sessions(tmp_path: Path) -> None:
    """Regression coverage for XSS escaping, filter-preserving search, safe poll errors, atomic import, and session revocation."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in {"/healthz", "/readyz"}:
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/api/v1/admin/clients":
            if request.headers.get("authorization") == "Bearer xss-trigger-token-0001":
                return httpx.Response(
                    500,
                    json={
                        "error": {
                            "code": "boom",
                            "message": "<script>alert(1)</script>",
                        }
                    },
                )
            return httpx.Response(200, json={"clients": []})
        if request.url.path.startswith("/api/v1/admin/tasks/"):
            return httpx.Response(
                404, json={"error": {"code": "task_not_found", "message": "gone"}}
            )
        return httpx.Response(404)

    key = parse_master_key(generate_vault_key_b64())
    cfg = AppConfig(
        server=ServerConfig(
            bind_host="127.0.0.1",
            port=8090,
            public_base_url="http://testserver",
            data_dir=tmp_path / "data",
        ),
        security=SecurityConfig(vault_key_file=tmp_path / "vault.key", secure_cookies=False),
        auth=AuthConfig(registration_mode="open", min_password_length=10),
        egress=EgressConfig(mode="homelab", allow_private_networks=True),
        ui=UIConfig(),
        trusted_proxy_networks=(),
        vault_primary_key_id="v1",
        vault_keyring={"v1": key},
    )
    app = create_app(cfg, password_hasher=FAST_HASHER, aegis_transport=httpx.MockTransport(handler))

    async with app.router.lifespan_context(app):
        st = app.state.webui
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as client:
            r_setup = await client.post(
                "/setup",
                data={
                    "username": "admin1",
                    "display_name": "Admin One",
                    "email": "one@example.com",
                    "password": "StrongPassword123!",
                },
            )
            assert r_setup.status_code == 303
            ck = r_setup.cookies.get(SESSION_COOKIE_NAME)
            assert ck
            client.cookies.set(SESSION_COOKIE_NAME, ck)
            sp = await st.repo.get_active_session_by_token(ck)
            assert sp is not None
            sess, admin_user = sp
            csrf = derive_csrf_token(sess.csrf_secret, sess.id)

            # Create a second user so we can test duplicate email handling in /settings/profile
            await st.repo.create_user(
                username="other",
                display_name="Other",
                password_hash=FAST_HASHER.hash_password("OtherPassword123!"),
                role="user",
                email="taken@example.com",
            )
            r_dup_email = await client.post(
                "/settings/profile",
                data={
                    "csrf_token": csrf,
                    "display_name": "Admin One",
                    "email": "taken@example.com",
                    "theme_preference": "dark",
                    "locale_preference": "en-US",
                },
            )
            assert r_dup_email.status_code == 303
            assert "/settings" in r_dup_email.headers["location"]

            # Create two servers (one returns XSS payload on /test)
            for name, tok in (
                ("Srv-A", "valid-token-aaaa-0001"),
                ("Srv-B", "xss-trigger-token-0001"),
            ):
                r_c = await client.post(
                    "/servers/create",
                    data={
                        "csrf_token": csrf,
                        "name": name,
                        "base_url": "https://192.168.1.10:8443",
                        "admin_token": tok,
                        "default_ttl_seconds": "60",
                        "tls_verify": "1",
                    },
                )
                assert r_c.status_code == 303

            srvs = await st.repo.list_user_servers(admin_user.id)
            srv_a = next(s for s in srvs if s.name == "Srv-A")
            srv_b = next(s for s in srvs if s.name == "Srv-B")

            # 1. XSS escaping in /servers/{id}/test HTMX HTML response
            r_xss = await client.post(
                f"/servers/{srv_b.id}/test",
                headers={"HX-Request": "true", "X-CSRF-Token": csrf},
            )
            assert r_xss.status_code == 200
            assert "<script>" not in r_xss.text
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r_xss.text

            # 2. Server update rejects short replacement token (<8 chars)
            r_short_tok = await client.post(
                f"/servers/{srv_a.id}/update",
                data={
                    "csrf_token": csrf,
                    "name": "Srv-A",
                    "base_url": srv_a.base_url,
                    "admin_token": "abc",
                },
                headers={"HX-Request": "true"},
            )
            assert r_short_tok.status_code == 204
            assert r_short_tok.headers.get("X-AW-Error") == "1"

            # 3. Poll error stops infinite 1.5s polling instead of 204 error loop
            r_poll_err = await client.get(f"/ui/tasks/{srv_a.id}/missing-task/poll")
            assert r_poll_err.status_code == 200
            assert 'hx-trigger="every 1.5s"' not in r_poll_err.text
            assert "aw-badge-err" in r_poll_err.text

            # 4. Malformed JSON and atomic import validation
            r_bad_json = await client.post(
                "/devices/import",
                data={"csrf_token": csrf, "server_id": srv_a.id, "json_payload": "{not-json"},
                headers={"HX-Request": "true"},
            )
            assert r_bad_json.status_code == 204
            assert r_bad_json.headers.get("X-AW-Error") == "1"

            r_partial = await client.post(
                "/devices/import",
                data={
                    "csrf_token": csrf,
                    "server_id": srv_a.id,
                    "json_payload": json.dumps(
                        {
                            "devices": [
                                {"name": "Good", "client_id": "r1", "mac": "aa:bb:cc:dd:ee:01"},
                                {"name": "Bad", "client_id": "r1", "mac": "not-a-mac"},
                            ]
                        }
                    ),
                },
                headers={"HX-Request": "true"},
            )
            assert r_partial.status_code == 204
            assert len(await st.repo.list_user_devices(admin_user.id)) == 0

            # 5. Devices grid preserves server_id filter and escapes SQLite LIKE wildcards
            await st.repo.create_device(
                user_id=admin_user.id,
                server_id=srv_a.id,
                client_id="r1",
                name="Box_100%",
                icon="computer",
                mac="aa:bb:cc:dd:ee:11",
                broadcast_ipv4="192.168.1.255",
            )
            await st.repo.create_device(
                user_id=admin_user.id,
                server_id=srv_b.id,
                client_id="r2",
                name="OtherBox",
                icon="computer",
                mac="aa:bb:cc:dd:ee:22",
                broadcast_ipv4="192.168.1.255",
            )
            r_grid = await client.get(f"/ui/devices-grid?server_id={srv_a.id}&q=Box")
            assert r_grid.status_code == 200
            assert "Box_100%" in r_grid.text
            assert "OtherBox" not in r_grid.text

            r_like = await client.get("/ui/devices-grid?q=%25")
            assert "Box_100%" in r_like.text
            assert "OtherBox" not in r_like.text

            # 6. Devices HTML uses AwDialog and shares navigation sync with the toolbar.
            r_dev_html = (await client.get(f"/?server_id={srv_a.id}")).text
            assert 'hx-sync="body:replace"' in r_dev_html
            assert 'data-aw-dialog="#dlg-add-device"' in r_dev_html
            assert 'mdui-dialog="' not in r_dev_html
            assert f"server_id={srv_a.id}" in r_dev_html and "lang=en-US" in r_dev_html

            # 7. Malformed invite integer returns clean ValidationError (no 500)
            r_bad_inv = await client.post(
                "/admin/invites/create",
                data={"csrf_token": csrf, "max_uses": "not-an-int", "ttl_hours": "24"},
                headers={"HX-Request": "true"},
            )
            assert r_bad_inv.status_code == 204
            assert r_bad_inv.headers.get("X-AW-Error") == "1"

            # Issuance renders a copyable result for both HTMX and standard form posts.
            for headers in ({"HX-Request": "true"}, {}):
                issued = await client.post(
                    "/admin/invites/create",
                    data={"csrf_token": csrf, "max_uses": "2", "ttl_hours": "48"},
                    headers=headers,
                )
                assert issued.status_code == 201
                assert issued.headers["cache-control"] == "no-store"
                assert "location" not in issued.headers and "hx-trigger" not in issued.headers
                assert issued.headers["hx-trigger-after-swap"] == "invitesChanged"
                assert 'id="dlg-issued-value"' in issued.text
                assert 'hx-history="false"' in issued.text
                assert "data-aw-copy-button" in issued.text
                match = re.search(
                    r"<textarea[^>]+data-aw-copy-source[^>]*>(aw-inv-[0-9a-f]{16})</textarea>",
                    issued.text,
                )
                assert match is not None
                code = match[1]
                assert issued.text.count(code) == 1
                assert await st.repo.peek_invite_code_valid(code)
                assert code not in (await client.get("/admin")).text
            assert await st.repo.get_setting("registration_mode", "") == "closed"

            # 8. Revoking current session via HTMX returns HX-Redirect: /login and clears cookie
            r_rev_self = await client.post(
                f"/settings/sessions/{sess.id}/revoke",
                headers={"HX-Request": "true", "X-CSRF-Token": csrf},
            )
            assert r_rev_self.status_code == 204
            assert r_rev_self.headers.get("HX-Redirect") == "/login"


async def test_device_edit_updates_in_place_without_legacy_paths(tmp_path: Path) -> None:
    key = parse_master_key(generate_vault_key_b64())
    cfg = AppConfig(
        server=ServerConfig(
            bind_host="127.0.0.1",
            port=8090,
            public_base_url="http://testserver",
            data_dir=tmp_path / "data",
        ),
        security=SecurityConfig(vault_key_file=tmp_path / "vault.key", secure_cookies=False),
        auth=AuthConfig(registration_mode="closed", min_password_length=10),
        egress=EgressConfig(mode="homelab", allow_private_networks=True),
        ui=UIConfig(),
        trusted_proxy_networks=(),
        vault_primary_key_id="v1",
        vault_keyring={"v1": key},
    )
    transport, _ = _mock_aegis_server_transport()
    app = create_app(cfg, password_hasher=FAST_HASHER, aegis_transport=transport)

    async with app.router.lifespan_context(app):
        state = app.state.webui
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            r_setup = await client.post(
                "/setup",
                data={
                    "username": "editor",
                    "display_name": "Editor",
                    "password": "StrongPassword123!",
                },
            )
            assert r_setup.status_code == 303
            cookie = r_setup.cookies.get(SESSION_COOKIE_NAME) or ""
            pair = await state.repo.get_active_session_by_token(cookie)
            assert pair is not None
            sess, user = pair
            csrf = derive_csrf_token(sess.csrf_secret, sess.id)

            servers = []
            for idx, url in enumerate(
                ("https://192.168.1.10:8443", "https://192.168.1.11:8443"), start=1
            ):
                assert (
                    await client.post(
                        "/servers/create",
                        data={
                            "csrf_token": csrf,
                            "name": f"Srv-{idx}",
                            "base_url": url,
                            "admin_token": "secret-aegis-admin-token-0001",
                            "default_ttl_seconds": "60",
                        },
                    )
                ).status_code == 303
            servers = await state.repo.list_user_servers(user.id)
            assert len(servers) == 2
            srv_a, srv_b = servers[0], servers[1]

            assert (
                await client.post(
                    "/devices/create",
                    data={
                        "csrf_token": csrf,
                        "server_id": srv_a.id,
                        "client_id": "router-01",
                        "name": "Old Name",
                        "mac": "AA:BB:CC:DD:EE:01",
                        "broadcast_ipv4": "192.168.1.255",
                        "port": "9",
                        "ttl_seconds": "30",
                        "group_name": "OLD",
                        "icon": "storage",
                        "notes": "before",
                        "is_favorite": "1",
                    },
                )
            ).status_code == 303
            devices = await state.repo.list_user_devices(user.id)
            assert len(devices) == 1
            dev = devices[0]
            created_at = dev.created_at_ms
            await state.repo.record_device_wake(
                user.id, dev.id, task_id="stale-task", status="ACKED"
            )

            page = (await client.get("/")).text
            assert 'id="dlg-edit-device"' in page and 'name="device_id"' in page
            assert "@click='openEdit(" in page

            update = {
                "csrf_token": csrf,
                "device_id": dev.id,
                "server_id": srv_b.id,
                "client_id": "router-02",
                "name": "New Name",
                "mac": "AA:BB:CC:DD:EE:99",
                "broadcast_ipv4": "192.168.2.255",
                "port": "7",
                "ttl_seconds": "",
                "group_name": "NEW",
                "icon": "tv",
                "notes": "after",
                "filter_group": "OLD",
            }
            assert (await client.post("/devices/update", data=update)).status_code == 303
            updated = await state.repo.get_user_device(user.id, dev.id)
            assert updated is not None
            assert (updated.server_id, updated.client_id, updated.name) == (
                srv_b.id,
                "router-02",
                "New Name",
            )
            assert (updated.mac, updated.broadcast_ipv4, updated.port) == (
                "aa:bb:cc:dd:ee:99",
                "192.168.2.255",
                7,
            )
            assert (updated.ttl_seconds, updated.group_name, updated.icon, updated.notes) == (
                None,
                "NEW",
                "tv",
                "after",
            )
            assert not updated.is_favorite
            assert updated.last_task_id is None and updated.last_task_status is None
            assert updated.created_at_ms == created_at
            assert len(await state.repo.list_user_devices(user.id)) == 1

            # HTMX edits refresh the filtered grid and toast once, without re-creating a device
            await state.repo.record_device_wake(user.id, dev.id, task_id="old-task", status="ACKED")
            r_htmx = await client.post(
                "/devices/update",
                data={**update, "name": "HTMX Name", "filter_group": "NEW"},
                headers={"HX-Request": "true", "X-CSRF-Token": csrf},
            )
            assert r_htmx.status_code == 200 and "HX-Trigger" in r_htmx.headers
            assert 'id="devices-grid"' in r_htmx.text and "HTMX Name" in r_htmx.text
            assert len(await state.repo.list_user_devices(user.id)) == 1

            # A foreign device and malformed input cannot mutate anything
            other = await state.repo.create_user(
                username="other",
                display_name="Other",
                password_hash=FAST_HASHER.hash_password("OtherPassword123!"),
            )
            foreign = await state.repo.create_device(
                user_id=other.id,
                server_id=srv_a.id,
                client_id="router-03",
                name="Foreign",
                icon="computer",
                mac="AA:BB:CC:DD:EE:03",
                broadcast_ipv4="192.168.1.255",
            )
            bad_headers = {"HX-Request": "true", "X-CSRF-Token": csrf}
            r_foreign = await client.post(
                "/devices/update", data={"device_id": foreign.id}, headers=bad_headers
            )
            assert r_foreign.status_code == 204 and r_foreign.headers.get("X-AW-Error") == "1"
            r_bad_mac = await client.post(
                "/devices/update", data={**update, "mac": "not-a-mac"}, headers=bad_headers
            )
            assert r_bad_mac.status_code == 204 and r_bad_mac.headers.get("X-AW-Error") == "1"
            unchanged = await state.repo.get_user_device(user.id, dev.id)
            assert unchanged is not None and unchanged.name == "HTMX Name"


def test_ui_palettes_and_dialog_textfield_invariants() -> None:
    """Verify palette swatches/labels stay in sync and MDUI/Alpine textfield bugs stay fixed."""
    from aegiswol_webui.i18n import TRANSLATIONS
    from aegiswol_webui.palettes import PALETTES
    from aegiswol_webui.web_helpers import STATIC_DIR, TEMPLATES_DIR

    css = (STATIC_DIR / "app.css").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    base_html = (TEMPLATES_DIR / "base.html").read_text(encoding="utf-8")
    devices_html = (TEMPLATES_DIR / "devices.html").read_text(encoding="utf-8")

    # Palette names and swatch parity between palettes.py, app.css, and i18n.py
    expected_zh = {
        "pink": "少女粉",
        "violet": "罗兰紫",
        "indigo": "科技蓝",
        "teal": "水鸭青",
        "blue": "天空蓝",
        "amber": "琥珀橙",
    }
    for pal in PALETTES:
        assert f"--aw-bar: {pal.swatch};" in css
        assert TRANSLATIONS["zh-CN"][f"admin.palette.{pal.id}"] == expected_zh[pal.id]
        assert TRANSLATIONS["en-US"][f"admin.palette.{pal.id}"] == pal.id.capitalize()
    # Each palette needs a loading-bar colour distinct from its appbar colour.
    for pal in PALETTES:
        owner = ":root" if pal.id == "pink" else f"body.aw-palette-{pal.id}"
        rule = css.split(owner + " {", 1)[1].split("}", 1)[0]
        assert "--aw-progress:" in rule
    assert "#aw-progress .mdui-progress-indeterminate" in css
    assert "var(--aw-progress) !important" in css
    assert TRANSLATIONS["en-US"]["admin.captcha_card"] == "CAPTCHA Settings"

    # Unified time formatting handles epoch ms and ISO-8601 strings (including microseconds)
    from aegiswol_webui.i18n import fmt_time, fmt_time_tag

    assert fmt_time("2026-11-27T07:42:35.534626Z") == "2026-11-27 07:42:35 UTC"
    assert fmt_time(1_764_229_355_534) == "2025-11-27 07:42:35 UTC"
    assert fmt_time(None) == "—"
    assert fmt_time("") == "—"

    # The template helper keeps UTC text as a no-JS fallback and exposes machine-readable
    # UTC for app.js to rewrite into the browser's local timezone.
    assert str(fmt_time_tag("2026-11-27T07:42:35.534626Z")) == (
        '<time datetime="2026-11-27T07:42:35Z" data-aw-time '
        'title="2026-11-27 07:42:35 UTC">2026-11-27 07:42:35 UTC</time>'
    )
    assert str(fmt_time_tag(1_764_229_355_534)).startswith(
        '<time datetime="2025-11-27T07:42:35Z" data-aw-time'
    )
    assert str(fmt_time_tag(None)) == "—"
    assert str(fmt_time_tag(None, "never")) == "never"
    assert "&lt;img" in str(fmt_time_tag("<img onerror=1>"))

    # Browser-local timezone rendering is wired into the initial load and HTMX swaps.
    assert "data-aw-time" in app_js
    assert "Intl.DateTimeFormat" in app_js and "formatToParts" in app_js
    assert 'hourCycle: "h23"' in app_js
    assert "htmx:oobAfterSwap" in app_js
    assert "awLocalized" in app_js
    for name in ("settings.html", "admin.html", "tasks.html", "routers.html"):
        assert "fmt_time_tag(" in (TEMPLATES_DIR / name).read_text(encoding="utf-8")
    assert "fmt_time_tag(" in (TEMPLATES_DIR / "partials/device_card.html").read_text(
        encoding="utf-8"
    )

    # Scroll control: HTMX boost auto-scroll disabled, app.js preserves same-page scroll
    assert '"scrollIntoViewOnBoost": false' in base_html
    assert "pendingScroll" in app_js

    # MDUI loads before Alpine, and app.js never calls mdui.updateTextFields (prevents [object Object] & red pristine fields)
    assert base_html.index("mdui.min.js") < base_html.index("alpine.min.js")
    assert "updateTextFields" not in app_js
    assert "domLoadedEvent" in app_js and "syncTextFields" in app_js

    # Floating-label TTL field uses mdui-textfield-helper rather than overlapping placeholder
    assert 'name="ttl_seconds"' in devices_html
    assert "placeholder=\"{{ t('devices.field.ttl_hint') }}\"" not in devices_html
    assert (
        "<div class=\"mdui-textfield-helper\">{{ t('devices.field.ttl_hint') }}</div>"
        in devices_html
    )
    # Search replaces the grid, and filter navigation swaps before another page request can start.
    assert 'hx-target="#devices-grid"\n      hx-swap="outerHTML"' in devices_html
    assert 'hx-swap="outerHTML"\n    hx-sync="body:replace"' in devices_html
    # App-shell carries dataset metadata to sync <body> on HTMX login/logout swaps
    assert 'data-csrf-token="{{ csrf_token }}"' in base_html
    assert "data-has-user=" in base_html
    assert "syncBodyFromShell" in app_js
    assert "new Set()" in app_js


async def test_theme_events_profile_email_footer_and_async_pills(tmp_path: Path) -> None:
    """Verify HTMX theme switching, profile email handling, compliant footer, async router pills, and unknown task diagnosis."""
    from urllib.parse import parse_qs, urlparse

    import aiosqlite

    from aegiswol_webui.aegis_client.diagnostics import diagnose_task
    from aegiswol_webui.config import FooterLink, validate_footer_url
    from aegiswol_webui.errors import ConfigError
    from aegiswol_webui.i18n import t

    # Unknown task status has its own diagnostic case.
    d_unk = diagnose_task({"status": "UNKNOWN", "attempt_count": 0}, locale="zh-CN")
    assert d_unk.case_code == "unknown_status"

    # Footer URL validator rejects javascript:, data:, and protocol-relative URLs
    assert validate_footer_url("/privacy") == "/privacy"
    assert validate_footer_url("https://example.com/terms") == "https://example.com/terms"
    for bad_url in ("javascript:alert(1)", "data:text/html,hi", "//evil.example/x"):
        try:
            validate_footer_url(bad_url)
            raise AssertionError(f"Expected ConfigError for {bad_url}")
        except ConfigError:
            pass

    key = parse_master_key(generate_vault_key_b64())
    cfg = AppConfig(
        server=ServerConfig(
            bind_host="127.0.0.1",
            port=8090,
            public_base_url="http://testserver",
            data_dir=tmp_path / "data",
        ),
        security=SecurityConfig(vault_key_file=tmp_path / "vault.key", secure_cookies=False),
        auth=AuthConfig(registration_mode="closed", min_password_length=10),
        egress=EgressConfig(mode="homelab", allow_private_networks=True),
        ui=UIConfig(
            footer_text="Default © 2026 <AegisWOL>",
            footer_links=(FooterLink(label="Docs", url="https://example.com/docs"),),
        ),
        trusted_proxy_networks=(),
        vault_primary_key_id="v1",
        vault_keyring={"v1": key},
    )
    transport, _ = _mock_aegis_server_transport()
    app = create_app(cfg, password_hasher=FAST_HASHER, aegis_transport=transport)

    async with app.router.lifespan_context(app):
        state = app.state.webui
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as client:
            # 1. Anonymous /setup page shows escaped default footer
            r_setup_page = await client.get("/setup")
            assert r_setup_page.status_code == 200
            assert "Default © 2026 &lt;AegisWOL&gt;" in r_setup_page.text
            assert 'href="https://example.com/docs"' in r_setup_page.text
            assert 'rel="noopener noreferrer"' in r_setup_page.text

            m_anon = re.search(r'name="anon_csrf_token" value="([^"]+)"', r_setup_page.text)
            assert m_anon is not None
            r_setup = await client.post(
                "/setup",
                data={
                    "anon_csrf_token": m_anon.group(1),
                    "username": "admin_fe",
                    "display_name": "Admin FE",
                    "email": "",
                    "password": "StrongPassword123!",
                },
            )
            assert r_setup.status_code == 303
            ck = r_setup.cookies.get(SESSION_COOKIE_NAME) or ""
            client.cookies.set(SESSION_COOKIE_NAME, ck)
            pair = await state.repo.get_active_session_by_token(ck)
            assert pair is not None
            sess, admin_user = pair
            csrf = derive_csrf_token(sess.csrf_secret, sess.id)

            # 2. Quick-theme via HTMX returns 204 + HX-Trigger and does not touch other profile columns
            await state.repo.update_user_profile(
                admin_user.id,
                display_name="Updated Elsewhere",
                email="fresh@example.com",
                theme_preference="system",
                locale_preference="en-US",
            )
            r_theme = await client.post(
                "/settings/quick-theme",
                headers={"HX-Request": "true", "X-CSRF-Token": csrf},
            )
            assert r_theme.status_code == 204
            trig = json.loads(r_theme.headers["HX-Trigger"])
            assert trig["aw-theme-changed"]["mode"] == "dark"
            after_theme = await state.repo.get_user_by_id(admin_user.id)
            assert after_theme is not None
            assert after_theme.theme_preference == "dark"
            assert after_theme.display_name == "Updated Elsewhere"
            assert after_theme.email == "fresh@example.com"
            assert after_theme.locale_preference == "en-US"

            # 3. Profile save: empty email, own email unchanged, case-insensitive duplicate, and non-email IntegrityError
            r_empty = await client.post(
                "/settings/profile",
                data={
                    "csrf_token": csrf,
                    "display_name": "Admin FE",
                    "email": "   ",
                    "theme_preference": "dark",
                    "locale_preference": "zh-CN",
                },
            )
            assert r_empty.status_code == 303
            assert parse_qs(urlparse(r_empty.headers["location"]).query)["msg"] == [
                t("zh-CN", "msg.profile_saved")
            ]

            await state.repo.create_user(
                username="user2",
                display_name="User Two",
                password_hash=FAST_HASHER.hash_password("OtherPassword123!"),
                email="taken@example.com",
            )
            r_dup = await client.post(
                "/settings/profile",
                data={
                    "csrf_token": csrf,
                    "display_name": "Admin FE",
                    "email": "TAKEN@example.com",
                    "theme_preference": "dark",
                    "locale_preference": "zh-CN",
                },
            )
            assert r_dup.status_code == 303
            assert parse_qs(urlparse(r_dup.headers["location"]).query)["msg"] == [
                t("zh-CN", "msg.email_taken")
            ]

            # Non-email IntegrityError must NOT be misreported as email_taken
            orig_update = state.repo.update_user_profile

            async def _boom(*args: object, **kwargs: object) -> None:
                raise aiosqlite.IntegrityError("CHECK constraint failed: users")

            state.repo.update_user_profile = _boom  # type: ignore[method-assign]
            try:
                r_err = await client.post(
                    "/settings/profile",
                    data={
                        "csrf_token": csrf,
                        "display_name": "Admin FE",
                        "email": "",
                        "theme_preference": "dark",
                        "locale_preference": "zh-CN",
                    },
                )
            finally:
                state.repo.update_user_profile = orig_update  # type: ignore[method-assign]
            assert r_err.status_code == 303
            assert parse_qs(urlparse(r_err.headers["location"]).query)["msg"] == [
                t("zh-CN", "msg.profile_save_failed")
            ]

            # 4. Admin footer save (escapes HTML, rejects javascript:) and reset
            r_bad_footer = await client.post(
                "/admin/footer",
                data={
                    "csrf_token": csrf,
                    "footer_text": "Corp",
                    "footer_links": "XSS | javascript:alert(1)",
                },
                headers={"HX-Request": "true"},
            )
            assert r_bad_footer.status_code == 204
            assert r_bad_footer.headers.get("X-AW-Error") == "1"

            r_ok_footer = await client.post(
                "/admin/footer",
                data={
                    "csrf_token": csrf,
                    "footer_text": "Internal <Notice>",
                    "footer_links": "Privacy | /privacy\nStatus | https://status.example.com",
                },
            )
            assert r_ok_footer.status_code == 303
            home_html = (await client.get("/")).text
            assert "Internal &lt;Notice&gt;" in home_html
            assert 'href="/privacy"' in home_html
            assert 'href="https://status.example.com"' in home_html

            r_reset_footer = await client.post("/admin/footer/reset", data={"csrf_token": csrf})
            assert r_reset_footer.status_code == 303
            assert "Default © 2026 &lt;AegisWOL&gt;" in (await client.get("/")).text

            # 5. Async router pills partial endpoint
            await client.post(
                "/servers/create",
                data={
                    "csrf_token": csrf,
                    "name": "Home Srv",
                    "base_url": "https://192.168.1.10:8443",
                    "admin_token": "secret-aegis-admin-token-0001",
                },
            )
            r_dash = await client.get("/")
            assert 'hx-get="/ui/router-pills"' in r_dash.text
            r_pills = await client.get("/ui/router-pills")
            assert r_pills.status_code == 200
            assert "home-router-01" in r_pills.text
            assert "aw-status-pill" in r_pills.text


async def test_admin_token_issuance_preserves_connection_credentials(tmp_path: Path) -> None:
    cfg = AppConfig(
        server=ServerConfig(public_base_url="http://testserver", data_dir=tmp_path / "data"),
        security=SecurityConfig(vault_key_file=tmp_path / "vault.key", secure_cookies=False),
        auth=AuthConfig(),
        egress=EgressConfig(mode="homelab", allow_private_networks=True),
        ui=UIConfig(),
        trusted_proxy_networks=(),
        vault_primary_key_id="v1",
        vault_keyring={"v1": parse_master_key(generate_vault_key_b64())},
    )
    base_url = "https://192.168.1.10"
    superadmin = generate_opaque_token()
    existing_token = generate_opaque_token()
    issued = f"aw-admin-{uuid.uuid4().hex}{uuid.uuid4().hex}"
    token_id = uuid.uuid4().hex
    etag = f'"{uuid.uuid4().hex}"'

    def upstream(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == f"Bearer {superadmin}"
        if request.url.path == "/api/v1/superadmin/clients":
            return httpx.Response(200, json={"clients": [{"client_id": "lab", "etag": etag}]})
        if request.url.path == f"/api/v1/superadmin/admin-tokens/{token_id}/rotate":
            assert request.method == "POST"
            return httpx.Response(200, json={"token": issued})
        assert request.url.path == "/api/v1/superadmin/admin-tokens"
        if request.method == "GET":
            return httpx.Response(
                200, json={"admin_tokens": [{"id": token_id, "name": "Lab", "client_ids": ["lab"]}]}
            )
        assert request.method == "POST"
        assert json.loads(request.content) == {
            "name": "Lab",
            "client_ids": ["lab"],
            "client_etags": {"lab": etag},
        }
        return httpx.Response(201, json={"token": issued})

    app = create_app(cfg, aegis_transport=httpx.MockTransport(upstream))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as web,
    ):
        state = app.state.webui
        user = await state.repo.create_user(
            username="operator", display_name="Operator", password_hash=None, role="user"
        )
        raw_session = generate_opaque_token()
        session = await state.repo.create_session(
            user_id=user.id,
            raw_token=raw_session,
            csrf_secret=generate_opaque_token(),
            ip_address="127.0.0.1",
            user_agent="test",
            ttl_hours=1,
        )
        web.cookies.set(SESSION_COOKIE_NAME, raw_session)
        headers = {"X-CSRF-Token": derive_csrf_token(session.csrf_secret, session.id)}
        connection_form = {"base_url": base_url, "name": "AegisWOL", "tls_verify": "1"}
        created = await web.post(
            "/servers/create",
            data={**connection_form, "admin_token": existing_token, "superadmin_token": superadmin},
            headers=headers,
        )
        assert created.status_code == 303
        (connection,) = await state.repo.list_user_servers(user.id)
        path = f"/servers/{connection.id}/admin-tokens"
        listing = await web.get(path)
        assert f'hx-get="{path}/create"' in listing.text
        assert 'id="token-dialog"' in listing.text
        assert 'name="client_registration"' not in listing.text
        assert re.search(
            rf'hx-post="{re.escape(path)}/{token_id}/revoke"[^>]*>\s*'
            r'<i class="mdui-icon material-icons" aria-hidden="true">delete</i>',
            listing.text,
        )
        hx_headers = {**headers, "HX-Request": "true"}
        fragment = await web.get(path, headers={**hx_headers, "HX-Target": "token-list"})
        assert fragment.status_code == 200 and 'id="main-content"' not in fragment.text
        page = await web.get(f"{path}/create", headers=hx_headers)
        assert f'value="lab:{etag}"' in unescape(page.text)
        assert 'id="dlg-token-access"' in page.text
        invalid = await web.post(f"{path}/create", data={"server_url": base_url}, headers=hx_headers)
        assert invalid.status_code == 204 and "showToast" in invalid.headers["HX-Trigger"]
        result = await web.post(
            f"{path}/create",
            data={
                "server_url": base_url,
                "name": "Lab",
                "selection": "gateway-etags",
                "client_registration": f"lab:{etag}",
            },
            headers=hx_headers,
        )
        rotated = await web.post(
            f"{path}/{token_id}/rotate", data={"server_url": base_url}, headers=hx_headers
        )
        for response in (result, rotated):
            assert response.status_code == 201 and response.headers["cache-control"] == "no-store"
            assert response.headers["HX-Trigger-After-Swap"] == "adminTokensChanged"
            assert 'id="dlg-issued-value"' in response.text and 'hx-history="false"' in response.text
            assert issued in response.text and "data-aw-copy-button" in response.text
            assert "<form" not in response.text
        assert issued not in (await web.get(path)).text
        assert (await web.post(f"{path}/save", headers=hx_headers)).status_code == 404
        assert await state.repo.get_user_server(user.id, connection.id) == connection
