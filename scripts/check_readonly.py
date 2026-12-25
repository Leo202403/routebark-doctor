#!/usr/bin/env python3
"""寻路狗公开只读网络体检脚本（0.8.9 只读逻辑，public-readonly 包装）。

与生财 SkillHub 包同源的只读探测实现。本文件不包含 SkillHub 运行进度上报，
也不包含官网 0.8.8 的安装、改配置、反馈或用量上报。

严格只读与最小权限边界：
1. 纯 Python 标准库进程内执行（零子进程，不调用 curl 或任何外部命令）：
   - DNS 检测：进程内守护线程调用 socket.getaddrinfo，对外仅输出是否解析出 IPv4/IPv6 与耗时，绝不打印或保存任何 IP 地址。
   - HTTPS 检测：直接复用 DNS 步骤在内存中解析出的套接字地址建立 TCP 连接，并以原域名设置
     SSLContext.wrap_socket(..., server_hostname=host) 做严格 TLS SNI 与证书主机名校验、发送 Host: host 请求头，
     避免对同一域名发起第二次无超时 getaddrinfo 解析；若 DNS 未解析出地址则直接跳过 HTTPS 连接并记录原因；
     不跟随重定向、丢弃响应正文，并将 SSLContext.keylog_filename 显式置为 None（绝不向磁盘写入 TLS 密钥日志）。
   - 超时口径（--timeout）：作为进程内守护线程等待 socket.getaddrinfo 返回的等待上限，以及 TCP/TLS 连接和单次 socket 读写等待超时
     （非跨多次分段读取的整次 HTTP 响应总时限；且受限于 Python 标准库零子进程模式，操作系统底层 getaddrinfo 调用本身不支持内核级异步取消）。
2. 仅检查当前环境变量键集合中是否存在 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY 等键名，
   绝不读取、解析、打印或向网络请求传递任何环境变量值（底层直连套接字不经过任何系统或环境代理）。
3. 绝不读取任何本机代理客户端配置、控制接口口令、订阅链接、运行日志、SSH 密钥或 AI 客户端会话日志。
4. 绝不在本机创建、修改或删除任何文件（含字节码缓存）；绝不修改系统、代理或服务器设置。
5. 绝不连接 routebark.com 或任何第三方服务器上报使用统计或诊断结果。
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

if sys.version_info < (3, 9):
    sys.stderr.write("需要 Python 3.9 或更高版本。\n")
    raise SystemExit(5)

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import http.client
import json
import os
import platform
import socket
import ssl
import statistics
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

TOOL_NAME = "routebark-doctor"
TOOL_VERSION = "0.8.9"
EDITION = "public-readonly"
FORMAT = "routebark-readonly-check-v1"
WEBSITE_FULL_URL = "https://routebark.com/doctor/"
NETWORK_URL = "https://routebark.com/network/"
FULL_EDITION_HINT = (
    "提示：当前为公开只读体检版（零写入、零黑盒安装、零凭据读取、零数据上报，仅 Python 3 标准库）。"
    "查看当前出口与在线检测请打开 "
    f"{NETWORK_URL}。"
    "需要自动安装客户端、分流规则与 AI 单独分组、备份与一键恢复等完整配置向导，请打开 "
    f"{WEBSITE_FULL_URL} "
    "（官网完整版会读写本机配置，权限更高，请先阅读页面说明再自行决定）。"
)

DEFAULT_TIMEOUT = 6
MIN_TIMEOUT = 1
MAX_TIMEOUT = 15
SLOW_DOMESTIC_MS = 500
SLOW_FOREIGN_MS = 1200

ALL_GROUPS: Tuple[str, ...] = ("domestic", "foreign", "ai")

PROXY_ENV_NAMES: Tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)

GROUP_TITLES: Mapping[str, str] = {
    "domestic": "国内公开站点",
    "foreign": "国际通用公开站点",
    "ai": "AI 官方公开入口",
}

# (id, group, label, url, method)
TARGETS: Tuple[Tuple[str, str, str, str, str], ...] = (
    ("baidu", "domestic", "百度", "https://www.baidu.com/", "HEAD"),
    ("qq", "domestic", "腾讯网", "https://www.qq.com/", "HEAD"),
    ("taobao", "domestic", "淘宝网", "https://www.taobao.com/", "HEAD"),
    ("google-204", "foreign", "Google 连通端点", "https://www.google.com/generate_204", "GET"),
    ("github", "foreign", "GitHub", "https://github.com/", "HEAD"),
    ("wikipedia", "foreign", "Wikipedia", "https://www.wikipedia.org/", "HEAD"),
    ("claude-api", "ai", "Claude 官方 API", "https://api.anthropic.com/", "HEAD"),
    ("claude-web", "ai", "Claude 网页端", "https://claude.ai/", "HEAD"),
    ("openai-api", "ai", "OpenAI 官方 API", "https://api.openai.com/v1/models", "HEAD"),
    ("chatgpt-web", "ai", "ChatGPT 网页端", "https://chatgpt.com/", "HEAD"),
)
TARGET_MAP: Mapping[str, Tuple[str, str, str, str, str]] = {row[0]: row for row in TARGETS}

REASON_LABELS: Mapping[str, str] = {
    "ok": "连通",
    "timeout": "连接超时",
    "dns_timeout": "因 DNS 超时已跳过连接",
    "target_dns": "因 DNS 解析失败已跳过连接",
    "connect_error": "无法建立连接",
    "tls_error": "TLS 握手失败",
    "transport_error": "网络传输失败",
}

SockAddrEntry = Tuple[int, Tuple[Any, ...]]


class SafeParser(argparse.ArgumentParser):
    """不回显外部传入的原始异常参数值。"""

    def error(self, message: str) -> None:  # noqa: ARG002
        self.print_usage(sys.stderr)
        self.exit(2, "参数不正确，请加 --help 查看只读体检支持的选项。\n")


def _elapsed_ms(start_ns: int) -> int:
    return max(0, int((time.monotonic_ns() - start_ns) / 1_000_000))


def _proxy_var_names(environ: Mapping[str, str]) -> List[str]:
    """仅检查环境变量键名集合中是否存在代理变量键，绝不调用 __getitem__ 或 get 读取变量值。"""
    present_keys = set(environ.keys())
    return [name for name in PROXY_ENV_NAMES if name in present_keys]


def _valid_builtin_target(target_id: str, url: str) -> bool:
    row = TARGET_MAP.get(target_id)
    if row is None or row[3] != url:
        return False
    parsed = urlsplit(url)
    return (
        parsed.scheme == "https"
        and parsed.username is None
        and parsed.password is None
        and bool(parsed.hostname)
        and parsed.port is None
        and parsed.query == ""
        and parsed.fragment == ""
    )


def _build_readonly_ssl_context() -> ssl.SSLContext:
    """创建严格证书校验的只读 TLS 客户端上下文，显式禁用 keylog_filename 以防 SSLKEYLOGFILE 写盘。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    if hasattr(ctx, "keylog_filename"):
        ctx.keylog_filename = None
    return ctx


def check_dns(hostname: str, timeout_seconds: int, environ: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:  # noqa: ARG001
    """进程内守护线程调用 socket.getaddrinfo；返回脱敏状态与仅供进程内 HTTPS 复用的 _sockaddrs（进入报告前剥离）。"""
    box: Dict[str, Any] = {}

    def _resolve() -> None:
        try:
            rows = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
            families = [
                family_num
                for family_num, family_const in ((4, socket.AF_INET), (6, socket.AF_INET6))
                if any(row[0] == family_const for row in rows)
            ]
            dedup_addrs: List[SockAddrEntry] = []
            seen = set()
            for family, _, _, _, sockaddr in rows:
                if family in (socket.AF_INET, socket.AF_INET6) and (family, sockaddr) not in seen:
                    seen.add((family, sockaddr))
                    dedup_addrs.append((family, sockaddr))
            box["families"] = families
            box["sockaddrs"] = dedup_addrs
        except OSError as exc:
            box["error"] = exc

    start_ns = time.monotonic_ns()
    worker = threading.Thread(target=_resolve, name=f"rb-dns-{hostname}", daemon=True)
    worker.start()
    worker.join(timeout=timeout_seconds)
    ms = _elapsed_ms(start_ns)
    if worker.is_alive():
        return {"state": "timeout", "families": [], "ms": ms}
    if "error" in box or not box.get("families") or not box.get("sockaddrs"):
        return {"state": "failed", "families": [], "ms": ms}
    return {
        "state": "resolved",
        "families": box["families"],
        "ms": ms,
        "_sockaddrs": box["sockaddrs"],
    }


class _ResolvedHTTPSConnection(http.client.HTTPSConnection):
    """直接连接已解析的 (family, sockaddr)，零二次 getaddrinfo、零代理转发，以原域名校验 TLS SNI 与证书。"""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        sockaddrs: Sequence[SockAddrEntry],
        deadline: float,
        context: ssl.SSLContext,
    ) -> None:
        remaining = max(0.1, deadline - time.monotonic())
        super().__init__(host, port=port, timeout=remaining, context=context)
        self._sockaddrs = list(sockaddrs)
        self._deadline = deadline

    def connect(self) -> None:
        if not self._sockaddrs:
            raise socket.gaierror("no resolved socket address available")
        last_err: Optional[OSError] = None
        raw_sock: Optional[socket.socket] = None
        for family, sockaddr in self._sockaddrs:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("connection deadline exceeded")
            candidate = socket.socket(family, socket.SOCK_STREAM)
            candidate.settimeout(remaining)
            try:
                candidate.connect(sockaddr)
                raw_sock = candidate
                break
            except OSError as exc:
                last_err = exc
                candidate.close()
        if raw_sock is None:
            if last_err is not None:
                raise last_err
            raise TimeoutError("connection deadline exceeded")
        try:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("tls handshake deadline exceeded")
            raw_sock.settimeout(remaining)
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
            remaining_after = self._deadline - time.monotonic()
            if remaining_after <= 0:
                raise TimeoutError("http read deadline exceeded")
            self.sock.settimeout(remaining_after)
        except BaseException:
            raw_sock.close()
            raise


def probe_https(
    target_id: str,
    timeout_seconds: int,
    environ: Optional[Mapping[str, str]] = None,  # noqa: ARG001
    *,
    sockaddrs: Optional[Sequence[SockAddrEntry]] = None,
) -> Dict[str, Any]:
    """复用已解析地址执行纯 Python 直连匿名 HTTPS 探测（server_hostname=host + Host: host，不跟重定向）。"""
    if target_id not in TARGET_MAP:
        raise ValueError("unknown target")
    _, _, _, url, method = TARGET_MAP[target_id]
    if not _valid_builtin_target(target_id, url):
        raise ValueError("invalid builtin target")

    parsed = urlsplit(url)
    host = parsed.hostname or ""
    path = parsed.path or "/"

    start_ns = time.monotonic_ns()
    deadline = time.monotonic() + timeout_seconds

    resolved_addrs = list(sockaddrs) if sockaddrs is not None else None
    if resolved_addrs is None:
        dns_res = check_dns(host, timeout_seconds)
        if dns_res["state"] != "resolved":
            reason = "dns_timeout" if dns_res["state"] == "timeout" else "target_dns"
            return {"reachable": False, "http_status": None, "reason": reason, "ms": _elapsed_ms(start_ns)}
        resolved_addrs = list(dns_res.get("_sockaddrs") or ())

    if not resolved_addrs:
        return {"reachable": False, "http_status": None, "reason": "target_dns", "ms": _elapsed_ms(start_ns)}

    ctx = _build_readonly_ssl_context()
    conn = _ResolvedHTTPSConnection(
        host,
        443,
        sockaddrs=resolved_addrs,
        deadline=deadline,
        context=ctx,
    )
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        conn.putheader("User-Agent", f"{TOOL_NAME}/{TOOL_VERSION}")
        conn.putheader("Connection", "close")
        conn.endheaders()
        response = conn.getresponse()
        code = int(response.status)
        ms = _elapsed_ms(start_ns)
        if 100 <= code <= 599:
            return {"reachable": True, "http_status": code, "reason": "ok", "ms": ms}
        return {"reachable": False, "http_status": None, "reason": "transport_error", "ms": ms}
    except (TimeoutError, socket.timeout):
        return {"reachable": False, "http_status": None, "reason": "timeout", "ms": _elapsed_ms(start_ns)}
    except socket.gaierror:
        return {"reachable": False, "http_status": None, "reason": "target_dns", "ms": _elapsed_ms(start_ns)}
    except ssl.SSLError:
        return {"reachable": False, "http_status": None, "reason": "tls_error", "ms": _elapsed_ms(start_ns)}
    except http.client.HTTPException:
        return {"reachable": False, "http_status": None, "reason": "transport_error", "ms": _elapsed_ms(start_ns)}
    except OSError:
        return {"reachable": False, "http_status": None, "reason": "connect_error", "ms": _elapsed_ms(start_ns)}
    finally:
        conn.close()


def _select_targets(scope: str) -> List[Tuple[str, str, str, str, str]]:
    if scope == "all":
        return list(TARGETS)
    return [row for row in TARGETS if row[1] == scope]


def _group_summary(items: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    reachable_times = [int(item["http"]["ms"]) for item in items if item["http"]["reachable"]]
    dns_ok = sum(1 for item in items if item["dns"]["state"] == "resolved")
    return {
        "tested": True,
        "total": len(items),
        "reachable": len(reachable_times),
        "dns_resolved": dns_ok,
        "median_ms": round(statistics.median(reachable_times)) if reachable_times else None,
    }


def diagnose(
    groups: Mapping[str, Mapping[str, Any]],
    items: Sequence[Mapping[str, Any]],
    proxy_vars: Sequence[str],
    scene: str,
) -> Dict[str, Any]:
    """仅基于本次实际检测的目标与各组真实 DNS/HTTPS 状态生成中文结论，绝不捏造未测组或误报全局 DNS 正常。"""
    tested_keys = [g for g in ALL_GROUPS if g in groups and groups[g].get("tested")]
    untested_keys = [g for g in ALL_GROUPS if g not in tested_keys]
    tested_titles = "、".join(GROUP_TITLES[g] for g in tested_keys)
    untested_note = (
        "（未测分组：" + "、".join(GROUP_TITLES[g] for g in untested_keys) + " 本次未检测）"
        if untested_keys
        else ""
    )
    has_proxy_env = any(name.lower() != "no_proxy" for name in proxy_vars)
    proxy_direct_note = (
        "检测到当前环境已设置代理环境变量（未读取内容），但本只读体检固定采用进程内直连探测（不读取或转发代理变量）；"
        "若你的终端工具依赖该代理环境变量工作，直连探测结果与走代理的实际路径可能不同。"
        if has_proxy_env
        else ""
    )

    total = len(items)
    dns_ok_items = [it for it in items if it["dns"]["state"] == "resolved"]
    dns_fail_items = [it for it in items if it["dns"]["state"] != "resolved"]
    http_ok_items = [it for it in items if it["http"]["reachable"]]
    http_fail_items = [it for it in items if not it["http"]["reachable"]]

    dom = groups.get("domestic") if "domestic" in tested_keys else None
    foreign = groups.get("foreign") if "foreign" in tested_keys else None
    ai = groups.get("ai") if "ai" in tested_keys else None

    suggestions: List[str] = []

    if total > 0 and len(dns_ok_items) == 0:
        verdict = "dns_all_failed"
        http_clause = (
            f"，HTTPS 连通 {len(http_ok_items)}/{total}"
            if http_ok_items
            else "，HTTPS 均未连通"
        )
        summary = (
            f"本次实际检测的{tested_titles}（共 {total} 个目标）系统 DNS 解析全部失败"
            f"（0/{total} 解析成功{http_clause}）{untested_note}。"
        )
        suggestions = [
            "请先检查本机 Wi-Fi 或网线是否已连接，以及系统网络设置中的 DNS 服务器地址是否可正常响应。",
            "若刚关闭或切换过代理/VPN 客户端，可能是系统 DNS 仍残留指向已退出的本地虚拟地址，可手动恢复为路由器自动获取 DNS 后重测。",
        ]
    elif total > 0 and len(http_ok_items) == 0:
        per_group_dns = "，".join(
            f"{GROUP_TITLES[g]} DNS 解析成功 {groups[g]['dns_resolved']}/{groups[g]['total']}"
            for g in tested_keys
        )
        if dom is not None and dom["reachable"] == 0 and (foreign is not None or ai is not None):
            verdict = "all_unreachable"
            summary = (
                f"本次实际检测的{tested_titles}（共 {total} 个目标）直连 HTTPS 全部未能连通"
                f"（{per_group_dns}；HTTPS 连通 0/{total}）{untested_note}。"
            )
            suggestions = [
                "国内与国际目标直连均不通，请优先检查本机基础网络连接、防火墙出站策略或路由器网络状态。",
                "可暂时退出所有代理或 VPN 软件后，在浏览器测试普通网页以确认基础宽带是否正常。",
            ]
        else:
            verdict = "scope_unreachable"
            summary = (
                f"本次实际检测的{tested_titles}（共 {total} 个目标）直连 HTTPS 全部未能连通"
                f"（{per_group_dns}；HTTPS 连通 0/{total}）{untested_note}。"
            )
            if "domestic" not in tested_keys:
                suggestions.append(
                    "本次仅检测了选定分组，未检测国内公开站点；如需区分基础宽带故障与跨境链路不通，可运行全量检测（--scope all）。"
                )
            suggestions.append(
                "本工具固定按直连探测（不读取代理变量）；若你使用代理客户端访问国际或 AI 服务，请在客户端界面手动确认主连接与“TUN / 虚拟网卡模式”是否开启。"
            )
    elif (
        dom is not None
        and dom["reachable"] == dom["total"]
        and dom["dns_resolved"] == dom["total"]
        and (foreign is not None or ai is not None)
        and (foreign is None or foreign["reachable"] == 0)
        and (ai is None or ai["reachable"] == 0)
    ):
        failed_groups = [g for g in ("foreign", "ai") if g in tested_keys]
        failed_titles = "、".join(GROUP_TITLES[g] for g in failed_groups)
        failed_items = [it for it in items if it["group"] in failed_groups]
        failed_dns_ok = sum(1 for it in failed_items if it["dns"]["state"] == "resolved")
        failed_total = len(failed_items)
        verdict = "outbound_blocked_direct"
        if failed_dns_ok == 0:
            summary = (
                f"本次实际检测的国内公开站点 DNS 与 HTTPS 全部连通（{dom['reachable']}/{dom['total']}），"
                f"但{failed_titles} DNS 解析全部失败（0/{failed_total}）且未建立 HTTPS 连接（0/{failed_total}）{untested_note}。"
            )
            first_tip = (
                f"国内目标 DNS 正常，但{failed_titles} DNS 解析全部失败：请检查境外域名是否需要通过代理客户端（如开启“TUN / 虚拟网卡模式”与客户端远程 DNS）解析，或当前本地 DNS 是否存在跨境解析失败或污染。"
            )
        elif failed_dns_ok < failed_total:
            summary = (
                f"本次实际检测的国内公开站点 DNS 与 HTTPS 全部连通（{dom['reachable']}/{dom['total']}），"
                f"但{failed_titles}仅部分完成 DNS 解析（{failed_dns_ok}/{failed_total}）且直连 HTTPS 全部未连通（0/{failed_total}）{untested_note}。"
            )
            first_tip = (
                f"国内目标 DNS 正常，但{failed_titles}存在域名解析失败且直连不通：请检查代理客户端的远程 DNS / 分流配置，或是否存在跨境 DNS 污染与连接阻断。"
            )
        else:
            summary = (
                f"本次实际检测的国内公开站点 DNS 与 HTTPS 全部连通（{dom['reachable']}/{dom['total']}），"
                f"{failed_titles} DNS 已返回解析结果（{failed_dns_ok}/{failed_total}）但直连 HTTPS 全部未连通（0/{failed_total}）{untested_note}。"
            )
            first_tip = (
                f"国内目标连通正常，{failed_titles}虽有 DNS 返回但直连 TCP/TLS 握手不通（跨境直连受阻或 DNS 被污染到不可达地址均会如此）：通常需通过代理客户端访问。"
            )
        suggestions = [
            first_tip,
            "若浏览器能开外网而终端 CLI 工具连不上：可在代理客户端界面手动开启“TUN / 虚拟网卡模式”，或由你本人在终端按客户端端口配置代理环境变量后测试原工具。",
            "若浏览器也打不开外网：请手动检查代理客户端主连接开关、订阅有效期，并切换到可用节点。",
        ]
    elif (
        foreign is not None
        and foreign["reachable"] == foreign["total"]
        and foreign["dns_resolved"] == foreign["total"]
        and ai is not None
        and ai["reachable"] == 0
        and (dom is None or (dom["reachable"] == dom["total"] and dom["dns_resolved"] == dom["total"]))
    ):
        verdict = "ai_unreachable"
        ok_titles = "、".join(GROUP_TITLES[g] for g in ("domestic", "foreign") if g in tested_keys)
        if ai["dns_resolved"] == 0:
            summary = (
                f"本次实际检测的{ok_titles} DNS 与 HTTPS 全部连通，但 AI 官方公开入口 DNS 解析全部失败"
                f"（0/{ai['total']}）且未建立 HTTPS 连接（0/{ai['total']}）{untested_note}。"
            )
            dns_tip = "通用站点 DNS 正常，但 AI 官方入口域名解析全部失败：请检查本地 DNS 或代理客户端分流 DNS 是否拦截/污染了 Claude 与 OpenAI 域名。"
        elif ai["dns_resolved"] < ai["total"]:
            summary = (
                f"本次实际检测的{ok_titles} DNS 与 HTTPS 全部连通，但 AI 官方公开入口仅 {ai['dns_resolved']}/{ai['total']} 解析出 DNS，"
                f"且直连 HTTPS 全部未连通（0/{ai['total']}）{untested_note}。"
            )
            dns_tip = "AI 官方入口存在部分域名 DNS 解析失败且直连不通：请核对代理客户端对 AI 域名的远程 DNS 与节点分流规则。"
        else:
            summary = (
                f"本次实际检测的{ok_titles}全部连通，AI 官方公开入口 DNS 已返回解析结果（{ai['dns_resolved']}/{ai['total']}）"
                f"但直连 HTTPS 全部失败（0/{ai['total']}）{untested_note}。"
            )
            dns_tip = "当前出口到 Claude / OpenAI 官方入口可能被阻断、DNS 解析受污染或严重丢包，建议在代理客户端中手动切换到支持地区的稳定节点。"
        suggestions = [
            dns_tip,
            "切换节点或开启虚拟网卡（TUN）模式后，请重启 Claude Code 或 Codex 再试。",
        ]
    elif dns_fail_items or http_fail_items:
        verdict = "partial_failure"
        details: List[str] = []
        for it in items:
            problems: List[str] = []
            if it["dns"]["state"] == "timeout":
                problems.append("DNS 超时")
            elif it["dns"]["state"] != "resolved":
                problems.append("DNS 解析失败")
            if not it["http"]["reachable"]:
                if it["http"].get("skipped_due_to_dns"):
                    problems.append("已跳过 HTTPS 连接")
                else:
                    problems.append("HTTPS " + REASON_LABELS.get(it["http"]["reason"], "未通"))
            if problems:
                details.append(f"{it['label']}（{'、'.join(problems)}）")
        summary = (
            f"本次实际检测的{tested_titles}（共 {total} 个目标）中，"
            f"DNS 解析成功 {len(dns_ok_items)}/{total}、HTTPS 连通 {len(http_ok_items)}/{total}，"
            f"部分目标存在异常：{'；'.join(details)}{untested_note}。"
        )
        suggestions = [
            "当前网络并非全部正常：请针对上方未连通或 DNS 失败的具体域名，分别核对对应域名的 DNS 解析、分流规则及出口节点连通性。",
            "若异常集中在国际或 AI 官方入口，可在代理客户端中手动切换到延迟稳定且地区受支持的节点，并查看官方状态页（status.claude.com / status.openai.com）。",
        ]
    elif dom is not None and (dom["median_ms"] or 0) >= SLOW_DOMESTIC_MS:
        verdict = "domestic_slow"
        summary = (
            f"本次实际检测的{tested_titles}均已连通，但国内公开站点直连响应偏慢"
            f"（中位耗时 {dom['median_ms']} 毫秒）{untested_note}。"
        )
        suggestions = [
            "请检查代理客户端是否开启了“全局模式”或虚拟网卡（TUN）下国内流量未设为直连，手动确认模式为“规则（Rule）/ 分流”。",
            "若未开启任何代理仍偏慢，建议插网线或切换到 5GHz Wi-Fi 后重测，排除 2.4GHz Wi-Fi 干扰与本地宽带拥塞。",
        ]
    elif (foreign is not None and (foreign["median_ms"] or 0) >= SLOW_FOREIGN_MS) or (
        ai is not None and (ai["median_ms"] or 0) >= SLOW_FOREIGN_MS
    ):
        verdict = "reachable_but_slow"
        slow_ms = max(
            foreign["median_ms"] or 0 if foreign is not None else 0,
            ai["median_ms"] or 0 if ai is not None else 0,
        )
        summary = (
            f"本次实际检测的{tested_titles}均已连通，但响应耗时偏高"
            f"（中位耗时最高约 {slow_ms} 毫秒）{untested_note}。"
        )
        suggestions = [
            "链路连通但延迟较高，可在代理客户端中手动对比距离更近、晚高峰丢包更少的节点。",
            "同时确认电脑未处于信号较弱的 2.4GHz Wi-Fi 或后台满载下载状态。",
        ]
    else:
        verdict = "ok"
        summary = (
            f"本次实际检测的{tested_titles}（共 {total} 个目标）系统 DNS 解析与匿名直连 HTTPS 握手全部正常，"
            f"响应耗时在合理范围内{untested_note}。"
        )
        if scene in ("ai", "terminal"):
            suggestions = [
                "本次实测目标在网络层与 TLS 握手均已连通；若 Claude Code 或 Codex 仍提示 401 / 403 / 429，请重点核对本机登录态与 API 额度（401/429）或当前出口地区是否在官方支持名单内（403）。",
                "建议在代理客户端中手动为 AI 服务固定同一个稳定出口节点，避免频繁切换出口 IP，修改后重启 AI 工具。",
            ]
        else:
            suggestions = [
                "本次实测目标连通正常；若其他未测分组或某个特定应用仍异常，可按需运行全量检测（--scope all）或在故障发生当下复测对比。",
            ]

    if proxy_direct_note:
        suggestions.append(proxy_direct_note)

    ai_statuses = [
        f"{item['label']} HTTP {item['http']['http_status']}"
        for item in items
        if item["group"] == "ai" and item["http"]["http_status"] in (401, 403, 429)
    ]
    if ai_statuses:
        suggestions.append(
            "注：本次匿名探测收到 "
            + "、".join(ai_statuses)
            + "，代表网络层已成功连达官方网关（匿名请求未携带任何账号凭据，收到 401/403 属正常网关响应；若实际登录使用时仍报 403，通常是出口地区受限）。"
        )

    return {"verdict": verdict, "summary": summary, "suggestions": suggestions}


def run_readonly_check(
    *,
    scope: str = "all",
    scene: str = "general",
    timeout_seconds: int = DEFAULT_TIMEOUT,
    environ: Optional[Mapping[str, str]] = None,
    dns_fn: Callable[[str, int, Optional[Mapping[str, str]]], Dict[str, Any]] = check_dns,
    http_fn: Callable[..., Dict[str, Any]] = probe_https,
) -> Dict[str, Any]:
    """执行只读检测并返回完全脱敏的结果字典（零子进程，复用 DNS 地址直连 HTTPS，无文件写入，无外部上报）。"""
    if timeout_seconds < MIN_TIMEOUT or timeout_seconds > MAX_TIMEOUT:
        raise ValueError("timeout out of range")
    safe_env = os.environ if environ is None else environ
    selected = _select_targets(scope)
    proxy_vars = _proxy_var_names(safe_env)
    system_name = platform.system() or "unknown"

    def check_one(row: Tuple[str, str, str, str, str]) -> Dict[str, Any]:
        target_id, group, label, url, _ = row
        host = urlsplit(url).hostname or ""
        dns_raw = dns_fn(host, timeout_seconds, safe_env)
        sockaddrs = dns_raw.get("_sockaddrs")
        dns_res = {k: v for k, v in dns_raw.items() if k != "_sockaddrs"}
        if dns_res.get("state") != "resolved":
            reason = "dns_timeout" if dns_res.get("state") == "timeout" else "target_dns"
            http_res: Dict[str, Any] = {
                "reachable": False,
                "http_status": None,
                "reason": reason,
                "ms": 0,
                "skipped_due_to_dns": True,
            }
        elif http_fn is probe_https:
            http_res = probe_https(target_id, timeout_seconds, safe_env, sockaddrs=sockaddrs)
        else:
            http_res = http_fn(target_id, timeout_seconds, safe_env)
        return {
            "id": target_id,
            "group": group,
            "label": label,
            "host": host,
            "url": url,
            "dns": dns_res,
            "http": http_res,
        }

    with ThreadPoolExecutor(max_workers=min(6, max(1, len(selected)))) as pool:
        items = list(pool.map(check_one, selected))

    groups: Dict[str, Dict[str, Any]] = {}
    untested_groups: List[str] = []
    for group_key in ALL_GROUPS:
        group_items = [item for item in items if item["group"] == group_key]
        if group_items:
            groups[group_key] = _group_summary(group_items)
        else:
            untested_groups.append(group_key)

    diagnosis = diagnose(groups, items, proxy_vars, scene)
    return {
        "format": FORMAT,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "edition": EDITION,
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "readonly_guarantees": {
            "files_written": False,
            "credentials_or_configs_read": False,
            "proxy_env_values_read": False,
            "subprocesses_spawned": False,
            "tls_keylog_written": False,
            "telemetry_sent": False,
        },
        "environment": {
            "system": system_name,
            "probe_mode": "direct_in_process_reuse_dns",
            "proxy_variables_present": proxy_vars,
        },
        "scope": scope,
        "scene": scene,
        "timeout_seconds": timeout_seconds,
        "tested_groups": [g for g in ALL_GROUPS if g in groups],
        "untested_groups": untested_groups,
        "groups": groups,
        "targets": items,
        "verdict": diagnosis["verdict"],
        "summary": diagnosis["summary"],
        "suggestions": diagnosis["suggestions"],
        "full_edition_url": WEBSITE_FULL_URL,
        "network_check_url": NETWORK_URL,
        "full_edition_hint": FULL_EDITION_HINT,
    }


def render_targets_list() -> str:
    lines = [
        f"【寻路狗只读网络体检 {TOOL_VERSION} · 内置公开检测目标清单（离线查看，未发起任何联网请求）】",
        "权限边界：纯 Python 进程内只读测试公开域名 DNS 与复用解析地址的直连匿名 HTTPS 连通性；零外部子进程；不读取代理变量值、凭据、代理配置或日志；不写 TLS 密钥日志或任何本机文件；不向 routebark.com 或任何第三方上报统计。",
        "超时口径：--timeout 作为守护线程等待系统 getaddrinfo 的上限，以及直连 TCP/TLS 连接和单次 socket 读写等待超时（非整次分段 HTTP 响应总时限；底层 OS getaddrinfo 自身无内核级异步取消）。",
        "",
    ]
    for group_key, title in GROUP_TITLES.items():
        lines.append(f"{title}（--scope {group_key}）：")
        for _, grp, label, url, method in TARGETS:
            if grp == group_key:
                lines.append(f"  - {label}：{url}（直连匿名 {method}）")
    lines.extend(["", FULL_EDITION_HINT, "检查结束。"])
    return "\n".join(lines)


def render_human_report(report: Mapping[str, Any]) -> str:
    env = report["environment"]
    proxy_vars = env["proxy_variables_present"]
    proxy_desc = (
        "检测到已设置代理环境变量（" + "、".join(proxy_vars) + "，未读取内容；本次按直连探测）"
        if proxy_vars
        else "未检测到代理环境变量（本次按直连探测）"
    )
    lines = [
        f"【寻路狗只读网络体检 {report['version']}】",
        "安全说明：本次在 Python 进程内仅发起公开域名 DNS 与复用解析地址的直连匿名 HTTPS 只读检测；零外部子进程，未读取代理变量值、凭据、代理配置或日志，未写 TLS 密钥日志或任何本机文件，未向任何第三方上报数据。",
        f"运行环境：{env['system']} | 终端代理变量：{proxy_desc}",
        "",
    ]
    for group_key in ALL_GROUPS:
        title = GROUP_TITLES[group_key]
        if group_key not in report["groups"]:
            lines.append(f"■ {title}：本次未检测")
            lines.append("")
            continue
        grp = report["groups"][group_key]
        med = f"，中位耗时 {grp['median_ms']} 毫秒" if grp["median_ms"] is not None else ""
        lines.append(f"■ {title}：连通 {grp['reachable']}/{grp['total']}（DNS 解析成功 {grp['dns_resolved']}/{grp['total']}{med}）")
        for item in report["targets"]:
            if item["group"] != group_key:
                continue
            dns_part = (
                f"DNS {item['dns']['ms']}ms"
                if item["dns"]["state"] == "resolved"
                else ("DNS 超时" if item["dns"]["state"] == "timeout" else "DNS 失败")
            )
            http = item["http"]
            if http["reachable"]:
                http_part = f"HTTPS 可达（HTTP {http['http_status']}，{http['ms']}ms）"
            elif http.get("skipped_due_to_dns"):
                http_part = f"HTTPS 已跳过（{REASON_LABELS.get(http['reason'], 'DNS 未解析出地址')}）"
            else:
                reason_zh = REASON_LABELS.get(http["reason"], "连接失败")
                http_part = f"HTTPS 未通（{reason_zh}，{http['ms']}ms）"
            lines.append(f"  · {item['label']}（{item['host']}）：{dns_part} | {http_part}")
        lines.append("")

    lines.append("【诊断结论】")
    lines.append(report["summary"])
    lines.append("")
    lines.append("【手动排查建议（仅指导手动核对，本工具不修改任何配置）】")
    for idx, step in enumerate(report["suggestions"], start=1):
        lines.append(f"{idx}. {step}")
    lines.extend(["", report["full_edition_hint"], "检查结束。"])
    return "\n".join(lines)


def _parse_timeout(raw: str) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("timeout must be integer") from None
    if value < MIN_TIMEOUT or value > MAX_TIMEOUT:
        raise argparse.ArgumentTypeError("timeout out of range")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = SafeParser(
        prog="check_readonly.py",
        description="寻路狗公开只读网络连通性体检（纯 Python 零子进程、复用 DNS 直连、零写入、零凭据读取、零第三方上报）。",
    )
    parser.add_argument(
        "--scope",
        choices=("all", "domestic", "foreign", "ai"),
        default="all",
        help="选择检测目标范围（默认 all；未选分组将标明本次未检测）",
    )
    parser.add_argument(
        "--scene",
        choices=("general", "foreign", "domestic", "ai", "terminal"),
        default="general",
        help="按用户描述的场景聚焦中文手动排查建议",
    )
    parser.add_argument(
        "--timeout",
        type=_parse_timeout,
        default=DEFAULT_TIMEOUT,
        help=(
            f"守护线程等待系统 getaddrinfo 的上限，以及直连 TCP/TLS 连接和单次 socket 读写超时秒数"
            f"（{MIN_TIMEOUT}-{MAX_TIMEOUT}，默认 {DEFAULT_TIMEOUT}；非整次分段 HTTP 响应总时限，且纯标准库零子进程下底层 OS getaddrinfo 自身不支持内核级异步取消）"
        ),
    )
    parser.add_argument(
        "--list-targets",
        action="store_true",
        help="离线打印内置固定公开检测域名与权限边界，不发起任何网络请求",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="输出脱敏 JSON 结果",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_targets:
        if args.json:
            payload = {
                "format": FORMAT,
                "tool": TOOL_NAME,
                "version": TOOL_VERSION,
                "edition": EDITION,
                "network_requests_performed": False,
                "targets": [
                    {"id": tid, "group": grp, "label": label, "url": url, "method": method}
                    for tid, grp, label, url, method in TARGETS
                ],
                "full_edition_url": WEBSITE_FULL_URL,
                "network_check_url": NETWORK_URL,
                "full_edition_hint": FULL_EDITION_HINT,
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(render_targets_list())
        return 0

    report = run_readonly_check(
        scope=args.scope,
        scene=args.scene,
        timeout_seconds=args.timeout,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_human_report(report))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0)
