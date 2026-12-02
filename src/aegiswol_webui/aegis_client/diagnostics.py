"""Concise, technical 4-case root-cause diagnostics for AegisWOL tasks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from markupsafe import Markup

from aegiswol_webui.i18n import fmt_time_tag


@dataclass(frozen=True, slots=True)
class TaskDiagnosis:
    case_code: str
    severity: str  # success | info | warning | error
    headline: str
    detail: str | Markup


def diagnose_task(task: dict[str, Any], *, locale: str = "zh-CN") -> TaskDiagnosis:
    """Produce a concise, accurate diagnosis of an AegisWOL task's state."""
    # An explicit upstream/poll failure must never be mislabelled as an EXPIRED
    # task — that would tell users to check their router PSK when the real cause
    # is a bad Admin Token, blocked egress target, or vault decryption failure.
    zh = locale != "en-US"
    poll_error = str(task.get("poll_error") or "").strip()
    if poll_error:
        return TaskDiagnosis(
            case_code="poll_error",
            severity="error",
            headline="无法查询任务状态" if zh else "Unable to Query Task",
            detail=(
                f"查询失败：{poll_error}。请检查服务端点配置、Admin Token 与网络出口策略。"
                if zh
                else f"Query failed: {poll_error}. Check server endpoint, Admin Token and egress policy."
            ),
        )
    status = str(task.get("status") or "PENDING").upper()
    # attempt_count comes from an untrusted upstream payload; a non-numeric
    # value used to raise ValueError during template rendering (HTTP 500).
    try:
        attempts = int(task.get("attempt_count") or 0)
    except (TypeError, ValueError):
        attempts = 0
    last_dispatched = task.get("last_dispatched_at")
    late_ack = task.get("late_ack_at")
    failure_code = task.get("last_failure_code")

    if status == "ACKED":
        return TaskDiagnosis(
            case_code="acked_confirmed",
            severity="success",
            headline="已成功广播" if zh else "Broadcast Confirmed",
            detail=(
                "网关已成功发送唤醒包"
                if zh
                else "Router has successfully transmitted the magic packet."
            ),
        )

    if status == "PENDING":
        return TaskDiagnosis(
            case_code="pending_poll",
            severity="info",
            headline="等待拉取" if zh else "Queued for Router Poll",
            detail=(
                "正在等待网关接收任务……"
                if zh
                else "Awaiting router to receive the task."
            ),
        )

    if status == "DISPATCHED":
        err_suffix = (
            f"（最近错误：{failure_code}）"
            if (zh and failure_code)
            else (f" (last error: {failure_code})" if failure_code else "")
        )
        return TaskDiagnosis(
            case_code="dispatched_awaiting_ack",
            severity="info",
            headline="等待回执" if zh else "Dispatched, Awaiting ACK",
            detail=(
                f"已下发 {attempts} 次{err_suffix}，等待网关确认……"
                if zh
                else f"Dispatched {attempts}x{err_suffix}, awaiting router ACK."
            ),
        )

    if status != "EXPIRED":
        return TaskDiagnosis(
            case_code="unknown_status",
            severity="warning",
            headline=f"未知任务状态 ({status})" if zh else f"Unknown Task Status ({status})",
            detail=(
                "服务器返回了无法识别的任务状态，请稍后刷新或检查服务端日志"
                if zh
                else "Server returned an unrecognized task status. Refresh later or check server logs."
            ),
        )

    # EXPIRED — 4-case diagnostics
    if attempts == 0 and not last_dispatched:
        return TaskDiagnosis(
            case_code="expired_never_polled",
            severity="error",
            headline="网关无响应" if zh else "Router Unresponsive",
            detail=(
                "网关未响应请求，请排查网关在线状态、网络连接或 PSK 密钥"
                if zh
                else "Router never polled for the task. Check router online status, network connectivity, and PSK."
            ),
        )

    if attempts >= 1 and failure_code:
        return TaskDiagnosis(
            case_code="expired_local_udp_failure",
            severity="error",
            headline=f"网关发包失败 ({failure_code})"
            if zh
            else f"Router UDP Error ({failure_code})",
            detail=(
                f"网关重试 {attempts} 次均失败（{failure_code}），请检查局域网接口、广播地址与防火墙权限"
                if zh
                else f"Router failed {attempts}x with `{failure_code}`. Check LAN interface and broadcast permissions."
            ),
        )

    if attempts >= 1 and late_ack:
        detail = (
            Markup("网关已发送唤醒包，但回执于超时后到达（%s）")
            if zh
            else Markup("Router transmitted the magic packet, but ACK arrived after expiry (%s).")
        ) % fmt_time_tag(late_ack)
        return TaskDiagnosis(
            case_code="expired_late_ack",
            severity="warning",
            headline="已超时的成功广播" if zh else "Broadcast Confirmed After Expiry",
            detail=detail,
        )

    return TaskDiagnosis(
        case_code="expired_dropped_or_proxy_buffered",
        severity="error",
        headline="回执丢失/代理缓冲" if zh else "ACK Lost / Proxy Buffered",
        detail=(
            f"已下发 {attempts} 次但无回执，请检查链路丢包并确认反向代理已关闭缓冲 (proxy_buffering off)。"
            if zh
            else f"Dispatched {attempts}x without ACK. Check packet loss and reverse proxy `proxy_buffering off`."
        ),
    )
