# AegisWOL WebUI.Py

[English](README.md) · 简体中文

独立的 Python Web 控制台，用于控制 AegisWOL Server。它具备经典 Material Design 界面、独立的多用户账户体系（本地 Argon2id 密码 + 带 PKCE 的 GitHub OAuth2）、AEAD 加密的 Token 保险库、Wake-on-LAN 设备收藏、批量分组唤醒，以及自动化的任务失败诊断。

## 环境要求

Linux · Python 3.11+（需 `venv`、`pip`）· `make`

## 快速开始

```sh
make setup
cp config.example.yaml config.yaml
chmod 0600 config.yaml
AEGISWOL_WEBUI_CONFIG_PATH=./config.yaml make dev
```

首次启动后打开 `http://127.0.0.1:8090/setup` 初始化管理员账户（此后公开注册会自动关闭）。生产环境推荐使用 Docker Compose，详见[部署文档](docs/deployment.md)。

## 文档

| 文档 | 内容 |
|---|---|
| [入门指南](docs/getting-started.md) | 本地开发、首次启动、管理员初始化 |
| [部署](docs/deployment.md) | Docker Compose（推荐）、反向代理、端口、恢复命令 |
| [GitHub 认证](docs/github-auth.md) | 创建 OAuth App、注册模式、绑定规则 |
| [CAPTCHA](docs/captcha.md) | 启用 Turnstile、其他服务商、锁定恢复 |
| [开发](docs/development.md) | 静态检查、测试 |

注：以上文档为英文。

## 参考

[Compose 文件](docker-compose.yml) · [配置示例](config.example.yaml) · [Nginx 参考配置](deploy/nginx-webui.conf)

## 许可证

MIT © 2026 Remik1r3n。详见 [LICENSE](LICENSE)。

随包捆绑的第三方资源各自保留原有许可条款，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
