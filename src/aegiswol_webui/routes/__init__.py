"""Modular FastAPI routers for AegisWOL WebUI.Py."""

from aegiswol_webui.routes.admin import router as admin_router
from aegiswol_webui.routes.auth import router as auth_router
from aegiswol_webui.routes.devices import router as devices_router
from aegiswol_webui.routes.server_tokens import router as server_tokens_router
from aegiswol_webui.routes.servers import router as servers_router
from aegiswol_webui.routes.settings import router as settings_router

__all__ = [
    "admin_router",
    "auth_router",
    "devices_router",
    "server_tokens_router",
    "servers_router",
    "settings_router",
]
