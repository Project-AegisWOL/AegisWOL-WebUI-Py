# AegisWOL WebUI.Py

[English](README.md) | 简体中文

**AegisWOL WebUI.Py**是一个独立的 Python Web 控制台，用于控制 AegisWOL Server。它具备**经典 Material Design** 界面、独立的多用户账户体系（本地 Argon2id 密码 + 带 PKCE 的 GitHub OAuth2）、AEAD 加密的管理员令牌保险库（Admin Token Vault）、Wake-on-LAN 设备收藏、批量分组唤醒，以及自动化的任务失败诊断。

## 快速开始

```bash
# 1. 创建虚拟环境并安装依赖
make setup

# 2. 准备配置文件（强制 0600 权限）
cp config.example.yaml config.yaml
chmod 0600 config.yaml

# 3. 校验配置并启动服务（首次启动自动生成 0600 权限的 vault.key）
AEGISWOL_WEBUI_CONFIG_PATH=./config.yaml make dev
```

首次启动后打开 `http://127.0.0.1:8090/setup` 初始化管理员账户（此后公开注册会自动关闭）。

## 命令行命令

```bash
# 校验 config.yaml 及 0600 文件权限
aegiswol-webui check-config --config ./config.yaml

# 生成 32 字节 Base64 格式的保险库主密钥
aegiswol-webui gen-vault-key

# 通过命令行创建管理员（推荐从环境变量提供密码；
# --password 仍可用，但会泄露到 shell 历史 / ps 输出）
AEGISWOL_WEBUI_ADMIN_PASSWORD='YourStrongPassword123' \
  aegiswol-webui create-admin --config ./config.yaml --username admin
# 替代方案：通过 stdin 管道传入，或省略全部密码选项进入交互式提示
printf '%s' 'YourStrongPassword123' | aegiswol-webui create-admin --config ./config.yaml --username admin

# 为家庭成员生成邀请码
aegiswol-webui create-invite --config ./config.yaml --max-uses 1 --ttl-hours 72 --note "Family"

# 轮换保险库主密钥，并重新加密所有已存储的服务端令牌（以及已存储的 CAPTCHA 密钥）
aegiswol-webui rotate-vault-key --config ./config.yaml

# 在 SQLite 中禁用 CAPTCHA（管理员被锁死时的恢复手段）
aegiswol-webui disable-captcha --config ./config.yaml
```

## 开发与验证

```bash
make check   # 依次执行 ruff check、ruff format --check、mypy --strict 和 pytest
```

## 部署

### Docker Compose（推荐）

随仓库提供的 [`docker-compose.yml`](docker-compose.yml) 是推荐的运行方式。首次构建前必须先创建 `config.yaml`。

```bash
cp config.example.yaml config.yaml
chmod 0600 config.yaml
docker compose up -d --build
```

对外提供服务前请编辑 `config.yaml`（至少要修改 `server.public_base_url`）。compose
服务以非 root 用户运行，因此 bind mount 的文件也必须属于该用户（或对其可读）；若启动时报权限错误，请用
`sudo chown` 调整属主。

它在宿主机上发布 `127.0.0.1:8090:8090`。compose 文件在镜像 entrypoint 后追加 `serve --host 0.0.0.0`，使 uvicorn 监听容器的 `eth0`；裸机安装时 `config.yaml` 中默认的 `bind_host: 127.0.0.1` 仍然安全。若不使用 compose 直接运行镜像，请自行给 `serve` 命令加上 `--host 0.0.0.0`。容器内置针对 `/healthz` 的健康检查。

8090 只是默认值。若宿主机上该端口已被占用，在项目目录的 `.env` 中设置如 `AEGISWOL_WEBUI_PORT=18090`，compose 会用它同时覆盖端口映射、`serve --port` 和健康检查；请同时把 `deploy/nginx-webui.conf` 中的 `proxy_pass` 目标改成新端口。

恢复类命令（`create-admin`、`create-invite`、`disable-captcha`、`rotate-vault-key`）会打开同一个 SQLite 文件并获取其 `flock`。执行前请先停止正在运行的服务，或者在停止主容器后，用挂载了数据卷的一次性容器来运行它们。

### 反向代理

请以 `deploy/nginx-webui.conf` 为参考。其中两项设置尤为关键：

- `proxy_buffering off` —— `EXPIRED` 任务诊断假设代理未开启缓冲；开启缓冲会复现 UI 提示你排查的「回执丢失」现象。
- `server.trusted_proxies` 必须包含 nginx 的 TCP 对端地址。当 nginx 运行在另一个容器或主机上时，需要把该 CIDR（例如 `172.18.0.0/16`）加入配置，否则 `X-Forwarded-For` 会被忽略，所有用户将共享同一个登录限流桶和同一个审计 IP。

`security.require_origin_header` 默认为 `false`，以便脚本客户端在没有 `Origin`/`Referer` 的情况下也能 POST 认证表单。仅在纯浏览器访问的部署场景下才建议开启。

## 许可证

MIT © 2026 Remik1r3n。详见 [LICENSE](LICENSE)。

随包捆绑的第三方资源各自保留原有许可条款，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
