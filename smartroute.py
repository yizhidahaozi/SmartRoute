# -*- coding: utf-8 -*-
"""
智能路由 SmartRoute —— 全自动智能分流（单文件版）
一个 EXE = 本地分流引擎 + PAC 服务 + 系统代理配置 + 中文科技感面板
不依赖任何外部引擎、第三方库或原始代码。

核心：智能 / 自动 / 科技
- 智能：进程 > 域名 > 国内 IP > 自动判断，四级决策
- 自动：上游自动扫描、端口自动识别、系统代理自动配置、进程自动识别
- 科技：深色面板、实时状态、一键掌控
"""

import os
import sys
import json
import time
import base64
import hashlib
import select
import socket
import struct
import threading
import queue
import shutil
import ipaddress
import subprocess
import tempfile
import traceback
from pathlib import Path
from urllib.parse import urlparse, parse_qsl, unquote
import urllib.request

import http.client
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000 if IS_WIN else 0
APP_VERSION = "2.5.1"
# 在线更新清单（只检查、只提示；跟着仓库 main 分支的 update.json 走，发新版时改它即可）
UPDATE_MANIFEST = "https://raw.githubusercontent.com/yizhidahaozi/SmartRoute/main/update.json"

# ============================================================
# 界面语言：zh 中文（默认）/ en English
#   L("中文原文") 在中文下原样返回，英文下查 EN 表；查不到退回中文
#   带 %s / %d 的模板同样可以进表（先查表再格式化）
# ============================================================
LANG = ["zh"]
EN = {
    # —— 顶栏 / 状态 ——
    "智能路由 · 全自动分流": "SmartRoute · Smart Split Routing",
    "智能路由": "SmartRoute",
    "  SMART ROUTE v%s  ·  智能 / 自动 / 科技": "  SMART ROUTE v%s  ·  Smart / Auto / Tech",
    "● 系统接管中": "● System proxy active",
    "● 系统接管中（系统代理被改动过，已自动接回）": "● System proxy active (changed externally, re-applied)",
    "● 系统代理已恢复（程序仍在运行）": "● System proxy restored (app still running)",
    "● 后台运行中（托盘可唤醒）": "● Running in background (click tray icon)",
    "当前出口：": "Exit: ",
    "当前出口：扫描中…": "Exit: scanning…",
    "请求 %d  ·  直连 %d  ·  代理 %d  ·  连接 %d": "Req %d  ·  Direct %d  ·  Proxy %d  ·  Conn %d",
    # —— 标签页 ——
    "智能总览": "Overview",
    "进程分流": "App Rules",
    "域名规则": "Domain Rules",
    "多功能订阅": "Multi-Sub",
    "上游代理": "Upstream Proxy",
    "运行日志": "Logs",
    # —— 总览页 ——
    "程序已在后台全自动运行": "Running automatically in the background",
    "● 自动接管系统代理：所有网站先经过本机智能判断，再决定直连还是代理。": "● Auto proxy takeover: every request goes through SmartRoute to pick direct or proxy.",
    "● 自动识别进程：每个连接会显示是哪个软件发起的，可按软件单独设置。": "● Process detection: each connection shows its app; rules can be set per app.",
    "● 自动发现上游：不用填地址和端口，程序会自己扫描本机/局域网的代理软件。": "● Auto upstream discovery: scans local/LAN proxy apps; no address or port needed.",
    "● 自动防断网：代理没开或上游失效时自动直连，网络不会中断。": "● Anti-disconnect: falls back to direct if the proxy is off or upstream fails.",
    "名词解释：": "Legend:",
    "直连": "Direct",
    "代理": "Proxy",
    "智能": "Smart",
    "= 不经过代理，国内网站/系统更新走这里": "= bypass proxy; domestic sites & system updates",
    "= 通过你的代理软件访问，Google/GitHub 等走这里": "= via your proxy; Google/GitHub etc.",
    "= 程序自动判断，默认模式": "= decided automatically; default mode",
    "一键体检": "Health Check",
    "重新接管": "Re-takeover",
    "恢复系统代理": "Restore Proxy",
    "⟳ 重新扫描上游": "⟳ Rescan Upstream",
    "⟳ 检查更新": "⟳ Check Update",
    "导出配置": "Export Config",
    "导入配置": "Import Config",
    "恢复出厂设置": "Factory Reset",
    "退出程序": "Exit",
    "开机自启（登录后自动在托盘运行）": "Start on login (tray)",
    "系统代理守护（被其它软件改后自动接回）": "Proxy guard (auto re-apply if changed)",
    # —— 上游页 ——
    "上游 = 你要借道的那台代理（局域网里的路由器、另一台电脑、别的代理软件）。支持 HTTP / SOCKS5（自动识别）。它和「多功能订阅」二选一：多功能订阅一开，上游自动让位，绝不叠加使用。":
        "Upstream = a proxy you borrow (router, another PC, another proxy app). HTTP / SOCKS5 are auto-detected. It and Multi-Sub are mutually exclusive: enabling it takes over automatically.",
    "启用上游代理": "Enable upstream proxy",
    "上游不通时允许直连（关掉 = 拦截，不暴露真实 IP）": "Allow direct fallback if upstream fails (off = block, no IP leak)",
    "安全 DNS：域名经代理 DoH 解析（防 DNS 泄漏）": "Secure DNS: resolve via DoH through proxy (no DNS leak)",
    "多功能订阅正在独占，上游开关暂时不生效": "Multi-Sub is in control; upstream switch inactive",
    "上游已关闭": "Upstream disabled",
    "⟳ 立即自动扫描": "⟳ Scan Now",
    "手动地址：": "Address: ",
    "端口：": "Port: ",
    "端口": "Port",
    "固定": "Pin",
    "恢复自动": "Auto",
    "上游账号：": "User: ",
    "密码：": "Pass: ",
    "保存账号": "Save",
    "（上游需要认证时才填，HTTP / SOCKS5 都支持）": "(only if upstream needs auth; HTTP / SOCKS5)",
    # —— 多功能订阅页 ——
    "独立开关。开了它，「上游代理」自动让位——两个不会同时用，不存在打架。关掉就回到上游代理 / 自动扫描。":
        "Independent switch. When on, Upstream Proxy steps aside — they never fight. Turn off to go back to Upstream Proxy / auto-scan.",
    "① 链接 / 订阅": "① Link / Sub",
    "粘贴": "Paste",
    "解析": "Parse",
    "订阅节点": "Sub Nodes",
    "⬇ 更新订阅": "⬇ Update Sub",
    "✓ 自动用最快的": "✓ Auto use fastest",
    "② 也可\n手动填": "② or fill\nmanually",
    "协议": "Protocol",
    "服务器地址": "Server",
    "传输方式": "Transport",
    "加密": "TLS",
    "ID / UUID（VMess、VLESS 必填）": "ID / UUID (VMess, VLESS)",
    "密码（Trojan、SS 必填）": "Password (Trojan, SS)",
    "路径（ws / grpc 用）": "Path (ws / grpc)",
    "SNI / 伪装域名": "SNI / Fake host",
    "● 启用多功能订阅": "● Enable Multi-Sub",
    "停用": "Disable",
    "测试节点": "Test Node",
    "节点不通时允许直连": "Allow direct fallback",
    "⌛ 历史记录": "⌛ History",
    "⟳ 刷新订阅": "⟳ Refresh Sub",
    "节点不通自动换下一个": "Auto-switch on failure",
    "定时刷新订阅": "Auto-refresh subscription",
    "多功能订阅运行中": "Multi-Sub running",
    "已开启，但内核没在跑": "Enabled, but core isn't running",
    "多功能订阅未启用": "Multi-Sub disabled",
    "多功能订阅运行中（%s）": "Multi-Sub running (%s)",
    "多功能订阅已开启但内核没在跑": "Multi-Sub enabled but core isn't running",
    "还没有配置节点": "No node configured",
    "未知": "Unknown",
    # —— 进程页 / 域名页 ——
    "附加功能：从运行中的软件里直接勾选，不用手写进程名。处理方式：直连 = 不经过代理，代理 = 走你的代理软件，智能（默认）= 自动判断":
        "Optional: pick running apps instead of typing names. Action: Direct = bypass proxy, Proxy = via your proxy, Smart (default) = decide automatically",
    "进程名": "Process",
    "进程号": "PID",
    "处理方式": "Action",
    "⟳ 刷新进程": "⟳ Refresh",
    "走代理": "Proxy",
    "走直连": "Direct",
    "删除规则": "Remove Rule",
    "+ 手动添加": "+ Add",
    "搜索进程：": "Search: ",
    "规则越具体越优先：进程规则 > 域名规则 > 智能判断。处理方式：直连 = 不经过代理，代理 = 走你的代理软件":
        "More specific wins: App rule > Domain rule > Smart. Action: Direct = bypass proxy, Proxy = via your proxy",
    "域名后缀": "Domain suffix",
    "+ 添加域名规则": "+ Add Domain Rule",
    "删除选中": "Delete Selected",
    # —— 动作名 ——
    "智能（默认）": "Smart (default)",
    # —— 动态出口文字 ——
    "多功能订阅独占（本地 %d）": "Multi-Sub (local %d)",
    "多功能订阅已开启但内核没在跑（已拦截，不会偷偷直连）": "Multi-Sub enabled but core isn't running (blocked, no silent direct)",
    "上游已关闭（需要代理的流量直连）": "Upstream disabled (proxy traffic goes direct)",
    "HTTP 代理": "HTTP proxy",
    "SOCKS 代理": "SOCKS proxy",
    "手动固定": "manual",
    "自动扫描": "auto-scan",
    "%s:%s（%s · %s）": "%s:%s (%s · %s)",
    "未发现可用上游（已拦截，不会直连）": "No upstream found (blocked, no direct)",
    "未发现可用上游，境外网站暂时直连": "No upstream found; overseas sites go direct for now",
    # —— 通用弹窗按钮/词 ——
    "确定": "OK",
    "取消": "Cancel",
    "关闭": "Close",
    "提示": "Notice",
    "用这个": "Use This",
    "选择处理方式": "Action",
    "这个要往哪边走？": "Which way should it go?",
    "走代理 = 交给你的代理软件        走直连 = 不经过代理": "Proxy = via your proxy app        Direct = bypass proxy",
    "手动添加进程": "Add Process",
    "添加域名规则": "Add Domain Rule",
    "选择订阅节点": "Choose Subscription Node",
    "历史记录": "History",
    "清空日志": "Clear Log",
    "共 %d 个节点，选中后点「用这个」": "%d nodes — select one, then click “Use This”",
    # —— 恢复出厂确认框 ——
    "配置会回到刚装好的状态：\n"
    "· 进程规则、域名规则、上游设置、节点、订阅、历史记录全部清空\n"
    "· 删除 日志\\ 和 备份\\ 里的全部内容\n"
    "· 清空 核心\\ 的内核配置与日志\n\n"
    "不会删除：SmartRoute.exe、核心\\xray.exe、核心\\里的图标、\n"
    "README、源码包。\n"
    "系统代理保持接管，网络不会断。\n\n"
    "恢复后需要重新解析并启用节点。":
        "Configuration returns to fresh-install state://n"
        "· App rules, domain rules, upstream, node, subscription, history — cleared\n"
        "· Everything in 日志\\ and 备份\\ — deleted\n"
        "· Core config & logs in 核心\\ — cleared\n\n"
        "Not deleted: SmartRoute.exe, 核心\\xray.exe, icon in 核心\\,\n"
        "README, source zip.\n"
        "System proxy stays in place; network stays up.\n\n"
        "You'll need to parse and enable a node again.",
    "确定恢复": "Reset Now",
    # —— 体检弹窗 ——
    "正在检查，网络项大概需要几秒…": "Checking… network tests may take a few seconds",
    "体检完成：%d 项正常，%d 项警告，%d 项异常": "Done: %d OK, %d warning, %d error",
    "重新体检": "Run Again",
    "体检项 %d": "Check %d",
    "检查出错：%s": "check error: %s",
    # —— 体检项 ——
    "分流引擎 %d": "Engine :%d",
    "127.0.0.1:%d 在监听": "127.0.0.1:%d is listening",
    "端口没在监听，分流引擎没起来": "port not listening — engine not running",
    "系统代理接管": "System proxy",
    "非 Windows 系统，跳过": "not Windows, skipped",
    "静态代理 + PAC 都已写入，浏览器和其它程序都受控": "static proxy + PAC both set; browsers & apps covered",
    "只写了 PAC 没写静态代理：Electron / Qt / 命令行等程序不走分流": "PAC only, no static proxy: Electron / Qt / CLI apps bypass routing",
    "写了静态代理但没有 PAC：浏览器可能不按规则分流": "static proxy without PAC: browsers may ignore rules",
    "系统代理没指向本程序（点上面「重新接管」）": "system proxy does not point here (click “Re-takeover”)",
    "PAC 服务 8765": "PAC service 8765",
    "正常（%d ms）": "OK (%d ms)",
    "拿不到 PAC 文件（%s）": "cannot fetch PAC (%s)",
    "SOCKS5 入口": "SOCKS5 entry",
    "没启动（只影响 Telegram / 游戏等只认 SOCKS5 的程序）": "not running (affects Telegram / games that only use SOCKS5)",
    "127.0.0.1:%d 连不上": "127.0.0.1:%d unreachable",
    "当前出口": "Current exit",
    "多功能订阅开着但内核没在跑 —— ": "Multi-Sub enabled but core isn't running — ",
    "已拦截，不会直连": "blocked, no direct fallback",
    "请求会回退直连": "requests fall back to direct",
    "（境外网站现在会直连，真实 IP 会暴露）": " (overseas sites go direct now; real IP exposed)",
    "代理通道": "Proxy path",
    "经分流引擎访问境外正常（HTTP %d，%d ms）": "overseas via engine OK (HTTP %d, %d ms)",
    "境外请求经引擎失败（HTTP %s，%s）": "overseas request via engine failed (HTTP %s, %s)",
    "国内直连": "Domestic direct",
    "经引擎访问国内正常（%d ms）": "domestic via engine OK (%d ms)",
    "经引擎访问国内失败（%s）": "domestic via engine failed (%s)",
    "出口 IP 对比": "Exit IP check",
    "直连和代理都取不到出口 IP（可能是网络断了）": "cannot get exit IP either way (network down?)",
    "经代理取不到出口 IP（直连 %s）": "cannot get proxied exit IP (direct %s)",
    "代理出口 %s（直连查询失败，只列出代理侧）": "proxied exit %s (direct lookup failed)",
    "直连和经代理都是 %s —— 境外流量可能没走代理": "direct and proxied are both %s — overseas traffic may not be proxied",
    "直连和经代理都是 %s（上游/节点都没开，属正常）": "direct and proxied both %s (no upstream/node enabled — normal)",
    "直连 %s → 经代理 %s（不同，代理已生效）": "direct %s → proxied %s (different; proxy is working)",
    "DNS 解析": "DNS",
    "安全 DNS · DoH %s": "Secure DNS · DoH %s",
    "系统 DNS": "System DNS",
    "www.baidu.com → %s（%s，%d ms）": "www.baidu.com → %s (%s, %d ms)",
    "www.baidu.com → %s（%s，%d ms）；建议打开「安全 DNS」，否则域名查询会走本机 DNS":
        "www.baidu.com → %s (%s, %d ms); turn on Secure DNS to stop local DNS queries",
    "解析 www.baidu.com 失败（%s，%d ms）": "failed to resolve www.baidu.com (%s, %d ms)",
    # —— 更新弹窗 ——
    "检查更新": "Check Update",
    "当前版本 v%s。只检查、提示，升不升级由你决定，不会强制也不会自动安装。":
        "Current version v%s. Check & notify only — upgrading is your choice; never forced, never silent.",
    "更新清单地址：": "Manifest URL: ",
    '清单就是一个 JSON 文件：{"version":"2.3","url":"下载地址","page":"发布页","sha256":"可选","notes":"更新说明"}\n'
    '默认已填官方清单（GitHub 上的 update.json）；也可换成自己的地址，清空就不检查。':
        'Manifest is a JSON file: {"version":"2.3","url":"download url","page":"release page","sha256":"optional","notes":"what\'s new"}\n'
        'Prefilled with the official update.json on GitHub; paste your own URL or clear it to disable.',
    "启动时自动检查（仅提示，不安装）": "Auto-check on start (notify only)",
    "还没配置更新清单地址（填一个 JSON 清单的网址，例如 GitHub 上的 raw 链接）":
        "No manifest URL configured (paste a JSON manifest link, e.g. a GitHub raw URL)",
    "拉取更新清单失败：%s": "Failed to fetch manifest: %s",
    "更新清单不是合法 JSON：%s": "Manifest is not valid JSON: %s",
    "更新清单格式不对：缺少 version 字段": "Bad manifest: missing version field",
    "正在检查…": "Checking…",
    "已是最新版本（v%s）": "You're up to date (v%s)",
    "发现新版本 v%s（当前 v%s）。是否升级由你决定。": "New version v%s available (current v%s). Upgrading is your choice.",
    "更新说明：\n": "What's new:\n",
    "下载后替换 SmartRoute.exe 即可，旧配置会保留。": "Replace SmartRoute.exe after download; your config is kept.",
    "保存地址": "Save URL",
    "更新清单地址已保存": "Manifest URL saved",
    "立即检查": "Check Now",
    "功能导航": "Navigation",
    "点「立即检查」联网核对最新版本（发现新版会自动开始下载，仍不会自动安装）。": "Click “Check Now” to check online (a new version downloads automatically, but is never installed without you).",
    "上次检查发现新版本 v%s（当前 v%s）。点「立即检查」获取下载链接与更新说明。":
        "Last check found v%s available (current v%s). Click “Check Now” for the download link and notes.",
    "打开下载页": "Open Download Page",
    "复制下载链接": "Copy Link",
    "已复制下载链接": "Download link copied",
    "下载新版本（智能加速）": "Download Update (smart speed-up)",
    # —— 下载加速 / 导入导出提示 ——
    "正在下载 v%s：%d%%（%s / %s）· %s · %s": "Downloading v%s: %d%% (%s / %s) · %s · %s",
    "经代理": "via proxy",
    "智能选路": "smart route",
    "下载失败：%s": "Download failed: %s",
    "已下载 v%s → %s": "Downloaded v%s → %s",
    "大小 %.1f MB · 用时 %.1f 秒 · 平均 %s · %s": "%.1f MB in %.1f s · avg %s · %s",
    "SHA256 校验通过": "SHA256 verified",
    "SHA256 不一致，别用这个文件！": "SHA256 mismatch — do not use this file!",
    "退出程序后，把新文件复制到程序目录、改名为 SmartRoute.exe 覆盖即可（配置保留）。":
        "Exit the app, copy the new file to the app folder and overwrite SmartRoute.exe (config is kept).",
    "打开所在文件夹": "Open Folder",
    "重新下载": "Download Again",
    "导出成功": "Export OK",
    "导入成功": "Import OK",
    "导出失败": "Export Failed",
    "导入失败": "Import Failed",
    "导入配置": "Import Config",
    "配置已导出到：\n%s\n\n注意：文件里包含订阅地址、节点等敏感信息，请不要随便发给别人。":
        "Config exported to://n%s//n//nNote: it contains subscription URLs and nodes — do not share it.",
    "将用文件里的配置覆盖当前全部配置\n（进程/域名规则、上游、节点、订阅、DNS 等），并立即生效。\n\n当前配置会自动备份到 备份 文件夹。\n继续吗？":
        "This replaces all current settings\n(app/domain rules, upstream, node, subscription, DNS, ...) and takes effect immediately.\n\nCurrent config will be backed up to the 备份 folder.\nContinue?",
    "配置已导入并生效。\n如果多功能订阅的开关状态有变化，请到「多功能订阅」页点「启用」或「停用」。":
        "Config imported and applied.\nIf the Multi-Sub switch changed, go to the Multi-Sub tab and click Enable / Disable.",
}


def L(s):
    """按当前界面语言取文字：中文原样返回，英文查表（查不到退回中文原文）"""
    if LANG[0] != "en":
        return s
    return EN.get(s, s)


def lang_cfg():
    """读取语言设置（rules.json 的 lang 字段，默认 zh）并同步到 LANG"""
    v = str(globals().get("RULES", {}).get("lang") or "zh").lower()
    if v not in ("zh", "en"):
        v = "zh"
    LANG[0] = v
    return v

# ============================================================
# 规则动作：界面显示中文，rules.json 里写中文或英文都认
#   direct / 直连 / 不走代理  → 直连
#   proxy  / 代理 / 走代理    → 代理
#   auto   / 智能 / 自动      → 智能判断
# ============================================================
ACTION_CN = {"direct": "直连", "proxy": "代理", "auto": "智能"}
ACTION_DEFAULT_CN = "智能（默认）"


def norm_action(v):
    """把各种写法统一成 direct / proxy / auto"""
    s = str(v if v is not None else "").strip().lower()
    if s in ("direct", "d", "直连", "不走代理", "直连不走代理"):
        return "direct"
    if s in ("proxy", "p", "代理", "走代理", "走代理服务器"):
        return "proxy"
    return "auto"


def action_cn(v):
    """动作的中文名；空值表示没单独设规则"""
    s = str(v if v is not None else "").strip()
    if s in ("", "—", "-"):
        return L(ACTION_DEFAULT_CN)
    return L(ACTION_CN[norm_action(s)])

# ============================================================
# 路径：exe 同目录优先，exe 内置资源兜底（单独拷走 exe 也能运行）
# ============================================================
def _app_dir():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent

BASE = _app_dir()
BUNDLED = Path(getattr(sys, "_MEIPASS", "")) if getattr(sys, "frozen", False) else BASE

RULES_PATH = BASE / "rules.json"
IPLIST_PATH = BASE / "china_ip_list.txt"
LOG_DIR = BASE / "日志"                 # 日志统一放这里：router.log / .old / 清空时的快照
LOG_PATH = LOG_DIR / "router.log"
STATE_PATH = BASE / "smartroute_state.json"
PROXY_BACKUP_PATH = BASE / ".smartroute_proxy_backup.json"
BACKUP_DIR = BASE / "备份"              # 只放配置快照 rules_*.json
ICON_NAME = "smartroute.ico"
INSTANCE_LOCK_PATH = BASE / ".smartroute.lock"
_INSTANCE_LOCK_HANDLE = None


def acquire_instance_lock():
    """跨平台单实例文件锁；锁由操作系统在进程退出时自动释放。"""
    global _INSTANCE_LOCK_HANDLE
    if _INSTANCE_LOCK_HANDLE is not None:
        return True
    try:
        INSTANCE_LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        handle = open(INSTANCE_LOCK_PATH, "a+b")
        if os.name == "nt":
            import msvcrt
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                handle.close()
                return False
        else:
            import fcntl
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                handle.close()
                return False
        _INSTANCE_LOCK_HANDLE = handle
        return True
    except Exception as e:
        log("单实例锁创建失败：%s" % e, "错误")
        return False


def _ensure_data(filename):
    """同目录没有数据文件时，从 exe 内置资源释放一份，保证单 exe 可独立运行"""
    target = BASE / filename
    if target.exists():
        return target
    src = BUNDLED / filename
    try:
        if src.exists():
            shutil.copy2(str(src), str(target))
    except Exception:
        pass
    return target


# ============================================================
# 日志：中文 + 线程安全 + GUI 队列
# ============================================================
_log_queue = queue.Queue()
_disk_queue = queue.Queue()        # 待落盘的日志行，由后台线程批量写，不占转发线程
_log_lock = threading.Lock()       # 保护 LOG_LINES
_log_enqueue_lock = threading.Lock()  # 保证 flush barrier 与 log 入队顺序
_log_file_lock = threading.Lock()  # 保护日志文件写入与滚动
_LOG_FLUSH_MARKER = object()
_log_writer = [None]
LOG_LINES = []
LOG_MAX_BYTES = 4 * 1024 * 1024   # 日志超过 4MB 滚动一次，只留上一份
_log_bytes = [0]


def _roll_log():
    """日志滚动：router.log → router.log.old（旧的那份直接覆盖）"""
    try:
        old = LOG_PATH.parent / (LOG_PATH.name + ".old")
        if old.exists():
            old.unlink()
        if LOG_PATH.exists():
            LOG_PATH.rename(old)
    except Exception:
        pass


def _log_writer_loop():
    """后台写盘：攒一批（最多 300 行）一次打开/写入/关闭，大幅减少 IO 与锁竞争"""
    while True:
        try:
            first = _disk_queue.get(timeout=1.0)
        except queue.Empty:
            continue
        chunk = [first]
        while len(chunk) < 300:
            try:
                chunk.append(_disk_queue.get_nowait())
            except queue.Empty:
                break
        barriers = [item[1] for item in chunk
                    if isinstance(item, tuple) and len(item) == 2
                    and item[0] is _LOG_FLUSH_MARKER]
        lines = [item for item in chunk
                 if not (isinstance(item, tuple) and len(item) == 2
                         and item[0] is _LOG_FLUSH_MARKER)]
        try:
            if lines:
                data = "\n".join(lines) + "\n"
                with _log_file_lock:
                    LOG_DIR.mkdir(parents=True, exist_ok=True)
                    with open(LOG_PATH, "a", encoding="utf-8") as f:
                        f.write(data)
                    _log_bytes[0] += len(data.encode("utf-8"))
                    if _log_bytes[0] > LOG_MAX_BYTES:
                        _log_bytes[0] = 0
                        _roll_log()
        except Exception:
            pass
        finally:
            # barrier 只会在它之前入队的日志写入尝试结束后释放。
            for event in barriers:
                event.set()


def _ensure_log_writer():
    w = _log_writer[0]
    if w is not None and w.is_alive():
        return
    t = threading.Thread(target=_log_writer_loop, daemon=True, name="log-writer")
    t.start()
    _log_writer[0] = t


def flush_log_disk(timeout=1.0):
    """等待 barrier 前的日志完成落盘尝试；超时返回 False。"""
    event = threading.Event()
    with _log_enqueue_lock:
        _ensure_log_writer()
        _disk_queue.put((_LOG_FLUSH_MARKER, event))
    return event.wait(max(0.0, float(timeout)))


def log(msg, level="信息"):
    line = "[%s] [%s] %s" % (time.strftime("%H:%M:%S"), level, msg)
    with _log_enqueue_lock:
        with _log_lock:
            LOG_LINES.append(line)
            if len(LOG_LINES) > 3000:
                del LOG_LINES[:-1500]
        _ensure_log_writer()
        _disk_queue.put(line)
        _log_queue.put(line)


def _prune_backups(keep=15):
    """备份目录只留最近 keep 个规则快照，否则每改一次配置就多一个文件、无限膨胀"""
    if not BACKUP_DIR.exists():
        return
    try:
        items = sorted(BACKUP_DIR.glob("rules_*.json"),
                       key=lambda p: p.stat().st_mtime, reverse=True)
    except Exception:
        return
    for old in items[keep:]:
        try:
            old.unlink()
        except Exception:
            pass


def find_icon():
    """图标位置：核心/smartroute.ico → 程序目录 → exe 内置那份"""
    for p in (CORE_DIR / ICON_NAME, BASE / ICON_NAME, BUNDLED / ICON_NAME):
        try:
            if p.exists():
                return p
        except Exception:
            pass
    return None


def _migrate_legacy_assets():
    """旧版把 xray.exe / smartroute.ico 放在根目录：启动时自动收进 核心/

    搬不动的（比如内核正在跑、文件被占用）就留在原位，程序两条路径都认。
    """
    try:
        CORE_DIR.mkdir(parents=True, exist_ok=True)
    except Exception:
        return
    for name in ("xray.exe", ICON_NAME):
        src = BASE / name
        dst = CORE_DIR / name
        try:
            if not src.exists():
                continue
            if dst.exists():
                src.unlink()          # 核心/ 已有新版，根目录这份是旧的
                continue
            shutil.move(str(src), str(dst))
        except Exception:
            pass


def _prune_logs(keep=8):
    """日志/ 里「清空时留的快照」只留最近 keep 份，免得越攒越多"""
    if not LOG_DIR.exists():
        return
    try:
        items = sorted(LOG_DIR.glob("log_*.txt"),
                       key=lambda p: p.stat().st_mtime, reverse=True)
    except Exception:
        return
    for old in items[keep:]:
        try:
            old.unlink()
        except Exception:
            pass


def _migrate_legacy_logs():
    """旧版把 router.log 写在根目录、日志快照混在 备份/ 里：启动时自动搬进 日志/"""
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
    except Exception:
        return
    for name in ("router.log", "router.log.old"):
        src = BASE / name
        if not src.exists():
            continue
        dst = LOG_DIR / name
        try:
            if dst.exists():
                src.unlink()
            else:
                shutil.move(str(src), str(dst))
        except Exception:
            pass
    try:
        if BACKUP_DIR.exists():
            for p in BACKUP_DIR.glob("log_*.txt"):
                dst = LOG_DIR / p.name
                if dst.exists():
                    p.unlink()
                else:
                    shutil.move(str(p), str(dst))
    except Exception:
        pass


# ============================================================
# Windows 系统 API：进程识别 / 进程枚举 / 托盘 / 系统代理
# ============================================================
if IS_WIN:
    import ctypes
    from ctypes import wintypes
    import winreg

    kernel32 = ctypes.windll.kernel32
    user32 = ctypes.windll.user32
    iphlpapi = ctypes.windll.iphlpapi
    advapi32 = ctypes.windll.advapi32
    wininet = ctypes.windll.wininet

    DWORD = wintypes.DWORD
    ULONG_PTR = ctypes.c_size_t

    class MIB_TCPROW_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ("dwState", DWORD),
            ("dwLocalAddr", DWORD),
            ("dwLocalPort", DWORD),
            ("dwRemoteAddr", DWORD),
            ("dwRemotePort", DWORD),
            ("dwOwningPid", DWORD),
        ]

    class MIB_TCPTABLE_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ("dwNumEntries", DWORD),
            ("table", MIB_TCPROW_OWNER_PID * 1),
        ]

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", DWORD),
            ("cntUsage", DWORD),
            ("th32ProcessID", DWORD),
            ("th32DefaultHeapID", ULONG_PTR),
            ("th32ModuleID", DWORD),
            ("cntThreads", DWORD),
            ("th32ParentProcessID", DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(DWORD), wintypes.BOOL, DWORD, DWORD, DWORD
    ]
    iphlpapi.GetExtendedTcpTable.restype = DWORD

    kernel32.OpenProcess.argtypes = [DWORD, wintypes.BOOL, DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, DWORD, wintypes.LPWSTR, ctypes.POINTER(DWORD)
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CreateToolhelp32Snapshot.argtypes = [DWORD, DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL

    _PID_LOCK = threading.Lock()    # 仅串行化同一进程内并发的 TCP 表扫描；不再缓存旧 PID

    def _match_client_pid(rows, client_port, proxy_port, my_pid):
        """在一组 (local_port, remote_port, pid) 里找出真正连接本地代理端口的客户端 PID。
        必须 local_port==client_port 且 remote_port==proxy_port 同时成立（精确匹配），
        单边匹配可能命中「别的连接凑巧占用了同一个端口」，把进程规则错套到别的进程。"""
        for lp, rp, pid in rows:
            if pid and pid != my_pid and lp == client_port and rp == proxy_port:
                return pid
        return 0

    def _lookup_pid_in_tcp_table(client_port, proxy_port):
        """读一次 Windows 扩展 TCP 表做精确匹配；返回 0 表示没找到/读取失败。"""
        try:
            size = DWORD(0)
            err = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), 0, 2, 4, 0)
            if err not in (0, 122):
                return 0
            buf = ctypes.create_string_buffer(size.value)
            err = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), 0, 2, 4, 0)
            if err != 0:
                return 0
            tbl = ctypes.cast(buf, ctypes.POINTER(MIB_TCPTABLE_OWNER_PID)).contents
            if not tbl.dwNumEntries:
                return 0
            rows_c = ctypes.cast(
                ctypes.addressof(tbl.table), ctypes.POINTER(MIB_TCPROW_OWNER_PID)
            )
            rows = []
            for i in range(tbl.dwNumEntries):
                row = rows_c[i]
                rows.append((socket.ntohs(row.dwLocalPort & 0xFFFF),
                             socket.ntohs(row.dwRemotePort & 0xFFFF),
                             row.dwOwningPid))
            return _match_client_pid(rows, client_port, proxy_port, os.getpid())
        except Exception:
            return 0

    def find_pid_for_client(client_port, proxy_port):
        """按「客户端本地端口 → 代理监听端口」反查发起连接的进程 PID。
        不做跨连接的 PID 缓存：Windows 会快速复用客户端临时端口，3 秒缓存会把
        新连接错认成上一个进程。每次都以当前 TCP 表为准，并做双端口精确匹配校验。"""
        if not IS_WIN:
            return 0
        try:
            client_port = int(client_port)
            proxy_port = int(proxy_port)
        except Exception:
            return 0
        if not (1 <= client_port <= 65535 and 1 <= proxy_port <= 65535):
            return 0
        for _attempt in range(2):
            with _PID_LOCK:
                pid = _lookup_pid_in_tcp_table(client_port, proxy_port)
            if pid:
                return pid
            time.sleep(0.004)
        return 0

    def get_proc_name(pid):
        if not pid:
            return "未知进程"
        # 不按 PID 缓存进程名：Windows 会复用 PID，长 TTL 可能把新进程误识别成旧进程。
        name = "未知进程"
        try:
            h = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
            if h:
                try:
                    buf = ctypes.create_unicode_buffer(512)
                    size = DWORD(512)
                    if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                        name = Path(buf.value).name
                finally:
                    kernel32.CloseHandle(h)
        except Exception:
            pass
        return name

    def list_processes():
        """枚举当前运行进程，用于面板选择"""
        if not IS_WIN:
            return []
        result = []
        try:
            snap = kernel32.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
            if snap in (0, -1):
                return []
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(pe)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                name = pe.szExeFile
                if name and pe.th32ProcessID not in (0, 4):
                    result.append((name, pe.th32ProcessID))
                ok = kernel32.Process32NextW(snap, ctypes.byref(pe))
            kernel32.CloseHandle(snap)
        except Exception:
            pass
        return sorted(set(result), key=lambda x: x[0].lower())

    BYPASS = ("localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;"
              "172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;"
              "172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;"
              "192.168.*;169.254.*;<local>")
    PROXY_KEYS = ("AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride")

    def _own_value(name, val, port):
        """判断这个注册表值是不是本程序自己写的，是则视为「未接管」"""
        s = str(val or "")
        if name == "AutoConfigURL":
            return ("8765/proxy.pac" in s) or ("127.0.0.1:8765" in s)
        if name == "ProxyServer":
            return ("127.0.0.1:%d" % port) in s
        return False

    def set_system_proxy(url, static_proxy=None):
        """先持久化原代理快照，再接管；快照写入失败时绝不修改注册表。"""
        if not IS_WIN:
            return dict((k, None) for k in PROXY_KEYS)
        port = globals().get("PROXY_PORT", 8899)
        if static_proxy is None:
            static_proxy = "127.0.0.1:%d" % port
        old = _load_proxy_snapshot()
        key = None
        try:
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                0, winreg.KEY_ALL_ACCESS
            )
            if old is None:
                cur = {}
                for name in PROXY_KEYS:
                    try:
                        cur[name] = winreg.QueryValueEx(key, name)[0]
                    except FileNotFoundError:
                        cur[name] = None
                old = _proxy_origin_values(cur, port)
            # 保留最初快照，但刷新本次接管标记；必须先落盘再改注册表。
            old["__managed__"] = {
                "AutoConfigURL": url, "ProxyEnable": 1,
                "ProxyServer": static_proxy, "ProxyOverride": BYPASS,
            }
            _save_proxy_snapshot(old, url, static_proxy, BYPASS)
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, url)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, static_proxy)
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, BYPASS)
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.CloseKey(key)
            key = None
            wininet.InternetSetOptionW(None, 39, None, 0)
            wininet.InternetSetOptionW(None, 37, None, 0)
            return old
        except Exception as e:
            if key is not None:
                try:
                    winreg.CloseKey(key)
                except Exception:
                    pass
                key = None
            try:
                restore_system_proxy(old)
            except Exception as rollback_error:
                log("系统代理写入失败且回滚失败：%s" % rollback_error, "错误")
            log("设置系统代理失败：%s" % e, "警告")
            raise RuntimeError("设置系统代理失败：%s" % e)

    def restore_system_proxy(old):
        """仅恢复仍保持 SmartRoute 接管值的注册表项，避免覆盖用户后来修改的项目。"""
        if not IS_WIN:
            return True
        if not old:
            old = _load_proxy_snapshot()
        if not old:
            return True
        port = globals().get("PROXY_PORT", 8899)
        key = None
        try:
            current = {}
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                0, winreg.KEY_ALL_ACCESS
            )
            for name in PROXY_KEYS:
                try:
                    current[name] = winreg.QueryValueEx(key, name)[0]
                except FileNotFoundError:
                    current[name] = None
            plan = _proxy_restore_plan(
                old, current, port, "http://127.0.0.1:8765/proxy.pac", BYPASS
            )
            if not plan:
                winreg.CloseKey(key)
                key = None
                _clear_proxy_snapshot()
                log("系统代理已不是 SmartRoute 接管状态，保留当前设置")
                return False
            for name, value in plan.items():
                if value is None:
                    try:
                        winreg.DeleteValue(key, name)
                    except FileNotFoundError:
                        pass
                else:
                    value_type = winreg.REG_DWORD if name == "ProxyEnable" else winreg.REG_SZ
                    winreg.SetValueEx(key, name, 0, value_type, value)
            winreg.CloseKey(key)
            key = None
            wininet.InternetSetOptionW(None, 39, None, 0)
            wininet.InternetSetOptionW(None, 37, None, 0)
            if not _clear_proxy_snapshot():
                log("系统代理已恢复，但原始快照清理失败；下次启动将再次核对", "警告")
            log("已恢复原来的系统代理设置")
            return True
        except Exception as e:
            log("恢复系统代理失败：%s" % e, "警告")
            return False
        finally:
            if key is not None:
                try:
                    winreg.CloseKey(key)
                except Exception:
                    pass



def read_system_proxy():
    """只读：当前用户的系统代理设置（体检、守护用）"""
    out = {"ProxyEnable": 0, "ProxyServer": "", "AutoConfigURL": "", "ProxyOverride": ""}
    if not IS_WIN:
        return out
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
            for name in out:
                try:
                    out[name] = winreg.QueryValueEx(key, name)[0]
                except Exception:
                    pass
    except Exception:
        pass
    return out


TAKEN = {"on": True}       # 系统代理是否由本程序接管；用户点「恢复系统代理」后为 False，守护不抢回来
GUARD_HIT = [0]            # 守护自动接回次数（界面据此提示）
_GUARD_LAST = [0.0]
GUARD_GAP = 6              # 守护检查间隔（秒）


def start_proxy_guard():
    """后台守护：别的软件把系统代理改掉/关掉后，几秒内自动接管回来。
    用户主动点「恢复系统代理」时 TAKEN 置 False，守护不会跟他对着干。"""
    def run():
        while True:
            time.sleep(GUARD_GAP)
            try:
                if not guard_cfg().get("enabled", True) or not TAKEN.get("on"):
                    continue
                port = int(globals().get("PROXY_PORT") or 8899)
                st = read_system_proxy()
                ok = (int(st.get("ProxyEnable") or 0) == 1
                      and ("127.0.0.1:%d" % port) in str(st.get("ProxyServer") or "")
                      and "8765/proxy.pac" in str(st.get("AutoConfigURL") or ""))
                if ok:
                    continue
                now = time.time()
                if now - _GUARD_LAST[0] < 5:
                    continue
                _GUARD_LAST[0] = now
                set_system_proxy("http://127.0.0.1:8765/proxy.pac")
                GUARD_HIT[0] += 1
                log("检测到系统代理被其它软件改动，已自动接管回来", "警告")
                notify_ui()
            except Exception:
                pass
    threading.Thread(target=run, daemon=True).start()


# ============================================================
# 状态
# ============================================================
def load_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(data):
    """状态文件同样原子写入：写临时文件 → fsync → os.replace，
    写入中断时旧文件保持完整，不会留下半截 JSON。"""
    try:
        _write_json_atomic(STATE_PATH, data)
    except Exception:
        pass


# ============================================================
# 安全 DNS（DoH / RFC 8484）：经代理用 HTTPS 查 A / AAAA，避免本地 DNS 泄漏
# ============================================================
_DOH_FAIL = [0.0]              # DoH 失败后的冷却截止时间，冷却期内直接走系统 DNS


def _doh_build_query(name, qtype=1):
    """构造 DNS 查询报文。ID 固定 0（RFC 8484 推荐，便于缓存）"""
    labels = [x for x in str(name or "").strip(".").split(".") if x]
    q = b"\x00\x00"
    q += struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)   # RD=1, QDCOUNT=1
    for lab in labels:
        hb = _idna_bytes(lab)[:63]
        q += bytes([len(hb)]) + hb
    q += b"\x00" + struct.pack(">HH", qtype, 1)
    return q


def _skip_dns_name(buf, pos):
    """跳过报文里的域名（含 0xC0 压缩指针），返回下一段起点"""
    while pos < len(buf):
        ln = buf[pos]
        if ln == 0:
            return pos + 1
        if ln & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + (ln & 0x3F)
    return pos


def _doh_parse_all(resp, qtype=1):
    """从 DNS 响应报文里取出全部匹配的 A / AAAA 记录（按报文顺序去重）。
    多 A/CDN 域名只取第一条会把境外地址漏掉，导致错误直连。"""
    ips = []
    try:
        if len(resp) < 12:
            return ips
        tid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", resp[:12])
        if flags & 0x000F:          # RCODE 非 0：NXDOMAIN / SERVFAIL 等
            return ips
        pos = 12
        for _ in range(qd):
            pos = _skip_dns_name(resp, pos) + 4
        for _ in range(an):
            pos = _skip_dns_name(resp, pos)
            if pos + 10 > len(resp):
                return ips
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", resp[pos:pos + 10])
            pos += 10
            rdata = resp[pos:pos + rdlen]
            pos += rdlen
            ip = None
            if rtype == 1 and qtype in (1, 255) and rdlen == 4:
                ip = socket.inet_ntoa(rdata)
            elif rtype == 28 and qtype in (28, 255) and rdlen == 16:
                ip = socket.inet_ntop(socket.AF_INET6, rdata)
            if ip and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def _doh_parse(resp, qtype=1):
    """兼容旧接口：返回第一条 A / AAAA 记录；无记录返回 None"""
    ips = _doh_parse_all(resp, qtype)
    return ips[0] if ips else None


def _doh_post(host, qtype, cfg, timeout=3.5):
    url = str(cfg.get("server") or "").strip()
    px = "http://127.0.0.1:%d" % int(globals().get("PROXY_PORT") or 8899)
    if cfg.get("via_proxy", True):
        handlers = [urllib.request.ProxyHandler({"http": px, "https": px})]
    else:
        handlers = [urllib.request.ProxyHandler({})]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=_doh_build_query(host, qtype), method="POST", headers={
        "Content-Type": "application/dns-message",
        "Accept": "application/dns-message",
        "User-Agent": "SmartRoute/%s" % APP_VERSION,
    })
    with opener.open(req, timeout=timeout) as r:
        return r.read(65535)


def _doh_exchange(host, qtype, cfg, timeout=3.5):
    return _doh_parse(_doh_post(host, qtype, cfg, timeout), qtype)


def _doh_exchange_all(host, qtype, cfg, timeout=3.5):
    """返回该类型全部记录（列表）；查询/解析失败抛异常，由调用方决定失败关闭。"""
    return _doh_parse_all(_doh_post(host, qtype, cfg, timeout), qtype)


def _doh_resolve(host, cfg=None, timeout=3.5):
    """经 DoH 解析域名。server 建议用 IP 写法（https://1.1.1.1/dns-query），
    避免「解析 DoH 服务器自己」递归；用域名写法时会自动回退系统 DNS 解析它。
    失败返回 None，由调用方回退系统 DNS。"""
    cfg = cfg or dns_cfg()
    url = str(cfg.get("server") or "").strip()
    host = str(host or "").strip().rstrip(".")
    if not url.startswith("https://") or not host:
        return None
    if time.time() < _DOH_FAIL[0]:
        return None
    try:
        doh_host = urlparse(url).hostname or ""
    except Exception:
        return None
    try:
        ipaddress.ip_address(doh_host)
    except ValueError:
        # 不经本地代理时，DoH 服务器域名本身也不能交给系统 DNS 解析。
        if not cfg.get("via_proxy", True):
            return None
        if doh_host.lower() == host.lower():
            return None          # 避免解析 DoH 服务器自己时递归
    try:
        ip = _doh_exchange(host, 1, cfg, timeout)
        if not ip:
            ip = _doh_exchange(host, 28, cfg, timeout)
        return ip
    except Exception:
        _DOH_FAIL[0] = time.time() + 60      # 冷却 60 秒，期间走系统 DNS
        return None


_ORIG_DOH_RESOLVE = _doh_resolve


def _doh_resolve_all(host, cfg=None, timeout=3.5):
    """经 DoH 取域名全部 A/AAAA 记录（A 在前、AAAA 在后，去重）。
    多 A/CDN 域名只取第一条会漏掉境外地址；任何一类查询失败都返回 []
    （安全模式下由 decide 默认按代理处理，fail-closed）。"""
    # 测试 / 上层若替换了单值解析钩子 _doh_resolve，这里沿用该钩子保持兼容。
    if _doh_resolve is not _ORIG_DOH_RESOLVE:
        ip = _doh_resolve(host, cfg, timeout)
        return [ip] if ip else []
    cfg = cfg or dns_cfg()
    url = str(cfg.get("server") or "").strip()
    host = str(host or "").strip().rstrip(".")
    if not url.startswith("https://") or not host:
        return []
    if time.time() < _DOH_FAIL[0]:
        return []
    try:
        doh_host = urlparse(url).hostname or ""
    except Exception:
        return []
    try:
        ipaddress.ip_address(doh_host)
    except ValueError:
        # 不经本地代理时，DoH 服务器域名本身也不能交给系统 DNS 解析。
        if not cfg.get("via_proxy", True):
            return []
        if doh_host.lower() == host.lower():
            return []            # 避免解析 DoH 服务器自己时递归
    ips, failed = [], 0
    for qtype in (1, 28):
        try:
            got = _doh_exchange_all(host, qtype, cfg, timeout) or []
        except Exception:
            failed += 1
            got = []
        for ip in got:
            if ip and ip not in ips:
                ips.append(ip)
    if failed:
        if failed >= 2:
            _DOH_FAIL[0] = time.time() + 60   # A/AAAA 都失败才整体冷却
        return []                              # 记录集不完整：不能断言全部在国内
    return ips


# ============================================================
# 规则引擎
# ============================================================
class RuleEngine:
    def __init__(self, rules):
        self.raw = rules
        self.proc = {}
        for k, v in (rules.get("process_rules") or {}).items():
            self.proc[k.lower()] = norm_action(v)
        self.domains = []
        for item in (rules.get("domain_rules") or []):
            suf = str(item.get("suffix", "")).lower().strip(".")
            if suf:
                self.domains.append((suf, norm_action(item.get("action", "auto"))))
        self.domains.sort(key=lambda x: len(x[0]), reverse=True)
        self.cn_nets = {}
        self._load_cn_ips()
        self._dns_cache = {}

    def _load_cn_ips(self):
        path = _ensure_data("china_ip_list.txt")
        try:
            with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        net = ipaddress.ip_network(line, strict=False)
                        if net.version == 4:
                            first = int(str(net.network_address).split(".")[0])
                            self.cn_nets.setdefault(first, []).append(net)
                    except Exception:
                        continue
        except Exception as e:
            log("读取国内 IP 库失败：%s" % e, "警告")

    def is_china_ip(self, ip_str):
        try:
            addr = ipaddress.ip_address(ip_str)
            if addr.version != 4:
                # 国内 IP 库只有 IPv4，IPv6 按段粗判：
                # 2400::/12 是 CNNIC 分给国内的（2408 联通 / 2409 移动 / 240e 电信），
                # 落在里面就直连，免得国内 IPv6 站点被误当成境外绕一圈代理。
                return addr in ipaddress.ip_network("2400::/12")
            for net in self.cn_nets.get(int(ip_str.split(".")[0]), []):
                if addr in net:
                    return True
        except Exception:
            pass
        return False

    def resolve_all(self, host):
        """解析域名全部地址（去重）。安全模式只走 DoH，失败返回 []，绝不回退系统 DNS。"""
        host = str(host or "")
        if "resolve" in self.__dict__:
            # 兼容测试/外部替换单值 resolve 的用法：沿用该单值钩子
            ip = self.resolve(host)
            return [ip] if ip else []
        now = time.time()
        cached = self._dns_cache.get(host)
        if cached is not None:
            ips_c, ts = cached
            # 解析成功缓存 5 分钟；失败只缓存 1 分钟，别让偶发失败卡太久
            ttl = 300 if ips_c else 60
            if now - ts < ttl:
                return list(ips_c)
        dcfg = self.raw.get("dns") if isinstance(self.raw, dict) else None
        safe_dns = isinstance(dcfg, dict) and bool(dcfg.get("safe"))
        ips = []
        if safe_dns:
            # 安全 DNS 模式必须 fail-closed；DoH 不可用时不能偷偷查询系统 DNS。
            try:
                ips = list(_doh_resolve_all(host, dcfg) or [])
            except Exception:
                ips = []
        else:
            for fam in (socket.AF_INET, socket.AF_INET6):
                try:
                    infos = socket.getaddrinfo(host, None, fam)
                except Exception:
                    continue
                for info in infos or []:
                    try:
                        ip = info[4][0]
                    except (IndexError, TypeError):
                        continue
                    if ip and str(ip) not in ips:
                        ips.append(str(ip))
        ips = [x for x in ips if x]
        if len(self._dns_cache) > 2000:   # 长期运行别让缓存无限涨
            self._dns_cache.clear()
        self._dns_cache[host] = (ips, now)
        return list(ips)

    def resolve(self, host):
        ips = self.resolve_all(host)
        return ips[0] if ips else None

    def _classify_ips(self, ips):
        """保守分类：全部有效地址都是国内/内网 → direct；任一境外 → proxy；无法确定 → None"""
        if not ips:
            return None
        direct = False
        for raw in ips:
            try:
                addr = ipaddress.ip_address(str(raw))
            except ValueError:
                return None
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                direct = True
                continue
            if self.is_china_ip(str(raw)):
                direct = True
                continue
            return "proxy"
        return "direct" if direct else None

    def _reason_for_ips(self, action, ips):
        if len(ips) == 1:
            ip = ips[0]
            # 域名解析到的地址可能是本机/内网（比如 localhost.weixin.qq.com → 127.0.0.1），
            # 这种必须直连，不能当境外流量送进代理
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private or addr.is_loopback or addr.is_link_local:
                    return "内网地址（%s）" % ip
            except ValueError:
                pass
            if action == "direct":
                return "国内网站（%s）" % ip
            return "境外网站（%s）" % ip
        shown = "、".join(str(x) for x in ips[:3]) + (" 等" if len(ips) > 3 else "")
        if action == "direct":
            return "国内/内网地址（%s）" % shown
        return "境外网站（%s）" % shown

    def decide(self, proc_name, host):
        """返回 (动作, 理由)。动作：direct 直连 / proxy 代理"""
        host_l = host.lower().rstrip(".")
        proc_key = (proc_name or "").lower()
        if proc_key in self.proc:
            return self.proc[proc_key], "进程规则：%s" % proc_name
        for suf, action in self.domains:
            if host_l == suf or host_l.endswith("." + suf):
                return action, "域名规则：.%s" % suf
        if (not host_l or host_l in ("localhost",) or host_l.endswith(".local")
                or host_l.endswith(".lan") or host_l.startswith("127.")
                or host_l.startswith("10.") or host_l.startswith("192.168.")
                or host_l.startswith("169.254.")):
            return "direct", "本机或内网地址"
        try:
            ip = ipaddress.ip_address(host_l)
            if ip.is_private or ip.is_loopback:
                return "direct", "内网 IP"
            if self.is_china_ip(host_l):
                return "direct", "国内 IP"
            return "proxy", "境外 IP"
        except ValueError:
            pass
        ips = self.resolve_all(host_l)
        action = self._classify_ips(ips)
        if action in ("direct", "proxy"):
            return action, self._reason_for_ips(action, ips)
        dcfg = self.raw.get("dns") if isinstance(self.raw, dict) else None
        safe_dns = isinstance(dcfg, dict) and bool(dcfg.get("safe"))
        if ips or safe_dns:
            # 有记录但无法分类，或安全 DNS 下解析失败/为空：不确定就默认代理（fail-closed）
            return "proxy", ("安全 DNS 解析失败，默认代理" if safe_dns and not ips
                             else "解析结果无法确定归属，保守走代理")
        if host_l.endswith((".cn", ".com.cn", ".net.cn", ".org.cn", ".gov.cn", ".edu.cn")):
            return "direct", "国内域名"
        return "proxy", "智能判断：境外域名"

    def reload(self, rules):
        self.__init__(rules)


# ============================================================
# 上游代理：自动扫描 + 手动固定
# ============================================================
COMMON_PORTS = [7890, 10809, 10808, 7897, 7891, 1080, 8080, 8118, 8502, 8888, 1081, 1087, 1086]
STATE = load_state()


def _tcp_open(host, port, timeout=0.5):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def test_upstream(host, port, mode="http"):
    """轻量协议识别；407 仅代表代理存在，不代表可直接使用。"""
    s = None
    try:
        s = socket.create_connection((host, port), timeout=1.2)
        s.settimeout(1.2)
        if mode == "socks":
            s.sendall(b"\x05\x01\x00")
            head = _recv_exact(s, 2)
            return bool(head and head[0] == 5 and head[1] in (0, 2))
        req = ("CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n"
               "Proxy-Connection: Keep-Alive\r\n\r\n")
        s.sendall(req.encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = s.recv(1024)
            if not chunk:
                break
            buf.extend(chunk)
        first = bytes(buf).split(b"\r\n", 1)[0]
        parts = first.split()
        if not first.startswith(b"HTTP/") or len(parts) < 2:
            return False
        try:
            status = int(parts[1])
        except ValueError:
            return False
        return status in (200, 407)
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def test_upstream_profile(profile, timeout=4):
    """验证指定配置能否建立真实 CONNECT 隧道，使用该配置独立的认证信息。"""
    up = (str(profile.get("host") or ""), int(profile.get("port") or 0),
          str(profile.get("proto") or "http").lower())
    auth = (str(profile.get("auth_user") or ""), str(profile.get("auth_pass") or ""))
    started = time.monotonic()
    sock = None
    try:
        sock = _connect_upstream(up, "1.1.1.1", 443, auth_override=auth)
        elapsed = int((time.monotonic() - started) * 1000)
        return True, elapsed, "CONNECT 隧道建立成功"
    except Exception as e:
        elapsed = int((time.monotonic() - started) * 1000)
        return False, elapsed, str(e)[:180]
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

def arp_hosts():
    hosts = []
    if not IS_WIN:
        return hosts
    try:
        import subprocess
        out = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True,
            encoding="gbk", errors="ignore",
            timeout=3, creationflags=CREATE_NO_WINDOW
        ).stdout
        for line in out.splitlines():
            parts = line.split()
            for p in parts:
                try:
                    ipaddress.ip_address(p)
                    if p not in hosts and not p.endswith(".255"):
                        hosts.append(p)
                except Exception:
                    pass
    except Exception:
        pass
    return hosts[:40]


def scan_upstream(quick=False):
    if core_cfg().get("enabled"):
        log("多功能订阅正在独占上游，扫描跳过（先停用多功能订阅才会用到局域网上游）", "自动")
        return []
    if not up_cfg().get("enabled", True):
        log("上游开关是关着的，扫描跳过", "自动")
        return []
    log("正在自动扫描上游代理…", "自动")
    last = STATE.get("last_good")
    if last and _is_self(last, STATE.get("port") or 0):
        STATE["last_good"] = None   # 之前存成了自己，作废
        STATE["port"] = None
        last = None
    if quick and not last:
        quick = False               # 没有可信的历史值，「快扫」等于扫不到，直接全扫
    hosts = ["127.0.0.1"]
    if not quick:
        hosts += arp_hosts()
    if last and last not in hosts:
        hosts.insert(1, last)
    ports = list(COMMON_PORTS[:6] if quick else COMMON_PORTS)
    last_port = STATE.get("port")
    if last_port and int(last_port) not in ports:
        ports.insert(0, int(last_port))
    found = None
    found_list = []
    try:
        from concurrent.futures import ThreadPoolExecutor, as_completed
        tasks = []
        with ThreadPoolExecutor(max_workers=24) as pool:
            for h in hosts:
                for p in ports:
                    if _is_self(h, p):
                        continue  # 别把自己的端口当上游
                    tasks.append(pool.submit(_probe, h, p))
            for fut in as_completed(tasks):
                try:
                    candidate = fut.result()
                except Exception:
                    candidate = None
                if candidate and not any(
                        x[0] == candidate[0] and int(x[1]) == int(candidate[1])
                        for x in found_list):
                    found_list.append(candidate)
        found_list.sort(key=lambda x: (0 if x[0] == last and int(x[1]) == int(last_port or 0) else 1,
                                       str(x[0]), int(x[1])))
        found = found_list[0] if found_list else None
        if found_list:
            u = up_cfg()
            existing = upstream_profiles()
            known = {p["id"] for p in existing}
            for host, port, proto in found_list:
                pid = _upstream_profile_id(host, port, proto)
                if pid not in known:
                    existing.append({
                        "id": pid, "name": "%s:%d (%s)" % (host, port, proto.upper()),
                        "host": host, "port": int(port), "proto": proto,
                        "auth_user": "", "auth_pass": "",
                    })
                    known.add(pid)
            u["profiles"] = existing[:100]
            save_rules_quiet()
            log("局域网扫描发现 %d 个上游代理，可在上游列表中手动选择" % len(found_list), "自动")
    except Exception as e:
        log("扫描上游代理时发生错误：%s" % e, "警告")
    if found:
        # 同一个上游 60 秒内重复发现就不刷日志了（启动会连扫好几次）
        same = (STATE.get("last_good") == found[0]
                and int(STATE.get("port") or 0) == int(found[1])
                and str(STATE.get("mode") or "") == str(found[2])
                and time.time() - float(STATE.get("ts") or 0) < 60)
        STATE["last_good"] = found[0]
        STATE["port"] = found[1]
        STATE["mode"] = found[2]
        STATE["ts"] = time.time()
        save_state(STATE)
        if not same:
            log("已自动发现上游：%s:%d（%s）" % (found[0], found[1], found[2]), "自动")
    else:
        # 旧的 last_good 已经在完整扫描中失效，不能继续作为「可信历史值」使用。
        if STATE.get("last_good"):
            STATE["last_good"] = None
            STATE["port"] = None
            STATE["mode"] = None
            STATE["ts"] = 0
            save_state(STATE)
            log("上次记录的上游已失效，已清除缓存地址", "警告")
        log("未发现可用上游代理，境外网站将暂时直连", "警告")
    return found


def _probe(host, port):
    if not _tcp_open(host, port, 0.35):
        return None
    if test_upstream(host, port, "http"):
        return (host, port, "http")
    if test_upstream(host, port, "socks"):
        return (host, port, "socks")
    return None


def _selfcheck():
    """接管后自检：真的能从分流引擎出网吗？
    出不去就在日志里直接报错，别让用户以为接管成功了其实全断。"""
    time.sleep(1.2)
    port = globals().get("PROXY_PORT", 8899)
    proxy = "http://127.0.0.1:%d" % port
    err = ""
    for url in ("http://www.gstatic.com/generate_204", "http://www.baidu.com"):
        try:
            op = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            r = op.open(url, timeout=10)
            if r.status in (200, 204):
                log("代理自检通过：%s 经分流引擎正常出网" % url.split("/")[2], "自动")
                return True
        except Exception as e:
            err = str(e)
    log("代理自检失败：%s。接管已写入，但流量出不去 —— 请检查上游代理或多功能订阅是否可用"
        % (err or "超时"), "错误")
    return False


# ============================================================
# 一键体检：把「到底通不通、有没有漏」一次查清楚
# ============================================================
def _http_get_via(url, proxy=None, timeout=6, limit=1024):
    """发一个 GET。proxy 传代理地址才走代理，传 None 强制直连（忽略系统/环境代理）。
    返回 (ok, code, ms, body_or_err)"""
    t0 = time.time()
    try:
        if proxy:
            op = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        else:
            op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, headers={"User-Agent": "SmartRoute/%s" % APP_VERSION})
        with op.open(req, timeout=timeout) as r:
            body = r.read(limit)
            return True, int(getattr(r, "status", 200)), int((time.time() - t0) * 1000), body.decode("utf-8", "ignore")
    except Exception as e:
        return False, int(getattr(e, "code", 0) or 0), int((time.time() - t0) * 1000), str(e)


def fetch_exit_ip(proxy=None, timeout=4):
    """取出口 IP。proxy=None 直连查；传代理地址则经分流引擎查。失败返回 None"""
    for url in ("http://api.ipify.org", "http://ip.3322.net"):
        ok, code, ms, body = _http_get_via(url, proxy, timeout, 128)
        if not ok:
            continue
        txt = (body or "").strip().split()[0] if (body or "").strip() else ""
        try:
            ipaddress.ip_address(txt)
            return txt
        except ValueError:
            continue
    return None


def run_health_checks():
    """返回 [(项目, 状态, 说明)]，状态 ∈ ok / warn / bad / info。网络项并发跑，几秒出结果"""
    from concurrent.futures import ThreadPoolExecutor
    port = int(globals().get("PROXY_PORT") or 8899)
    proxy = "http://127.0.0.1:%d" % port

    def c_engine():
        if _tcp_open("127.0.0.1", port, 0.8):
            return (L("分流引擎 %d") % port, "ok", L("127.0.0.1:%d 在监听") % port)
        return (L("分流引擎 %d") % port, "bad", L("端口没在监听，分流引擎没起来"))

    def c_sysproxy():
        if not IS_WIN:
            return (L("系统代理接管"), "info", L("非 Windows 系统，跳过"))
        st = read_system_proxy()
        en = int(st.get("ProxyEnable") or 0)
        srv = str(st.get("ProxyServer") or "")
        pac = str(st.get("AutoConfigURL") or "")
        has_static = ("127.0.0.1:%d" % port) in srv
        has_pac = "8765/proxy.pac" in pac
        if en == 1 and has_static and has_pac:
            return (L("系统代理接管"), "ok", L("静态代理 + PAC 都已写入，浏览器和其它程序都受控"))
        if en == 1 and has_pac and not has_static:
            return (L("系统代理接管"), "warn", L("只写了 PAC 没写静态代理：Electron / Qt / 命令行等程序不走分流"))
        if en == 1 and has_static and not has_pac:
            return (L("系统代理接管"), "warn", L("写了静态代理但没有 PAC：浏览器可能不按规则分流"))
        return (L("系统代理接管"), "bad", L("系统代理没指向本程序（点上面「重新接管」）"))

    def c_pac():
        ok, code, ms, body = _http_get_via("http://127.0.0.1:8765/proxy.pac", None, 3)
        if ok and "FindProxyForURL" in body:
            return (L("PAC 服务 8765"), "ok", L("正常（%d ms）") % ms)
        return (L("PAC 服务 8765"), "bad", L("拿不到 PAC 文件（%s）") % ((body or "no response")[:60]))

    def c_socks():
        if not globals().get("SOCKS_SERVER"):
            return (L("SOCKS5 入口"), "warn", L("没启动（只影响 Telegram / 游戏等只认 SOCKS5 的程序）"))
        sp = int(globals().get("SOCKS_PORT") or 1080)
        if _tcp_open("127.0.0.1", sp, 0.8):
            return (L("SOCKS5 入口"), "ok", L("127.0.0.1:%d 在监听") % sp)
        return (L("SOCKS5 入口"), "bad", L("127.0.0.1:%d 连不上") % sp)

    def c_exit():
        txt = upstream_text()
        c = core_cfg()
        if c.get("enabled"):
            if core_running():
                return (L("当前出口"), "ok", txt)
            return (L("当前出口"), "bad", L("多功能订阅开着但内核没在跑 —— ") +
                    (L("已拦截，不会直连") if leak_blocked() else L("请求会回退直连")))
        if get_upstream():
            return (L("当前出口"), "ok", txt)
        if leak_blocked():
            return (L("当前出口"), "bad", txt)
        return (L("当前出口"), "warn", txt + L("（境外网站现在会直连，真实 IP 会暴露）"))

    def c_proxy_net():
        ok, code, ms, body = _http_get_via("https://www.google.com/generate_204", proxy, 6)
        if ok and code in (200, 204):
            return (L("代理通道"), "ok", L("经分流引擎访问境外正常（HTTP %d，%d ms）") % (code, ms))
        detail = L("境外请求经引擎失败（HTTP %s，%s）") % (code or "-", (body or L("超时"))[:50])
        if leak_blocked():
            return (L("代理通道"), "bad", detail)
        return (L("代理通道"), "warn", detail)

    def c_direct_net():
        ok, code, ms, body = _http_get_via("http://www.baidu.com", proxy, 6)
        if ok and code == 200:
            return (L("国内直连"), "ok", L("经引擎访问国内正常（%d ms）") % ms)
        return (L("国内直连"), "bad", L("经引擎访问国内失败（%s）") % ((body or L("无响应"))[:60]))

    def c_ip_leak():
        box = {}

        def one(key, px):
            try:
                box[key] = fetch_exit_ip(px, 4)
            except Exception:
                box[key] = None
        t1 = threading.Thread(target=one, args=("d", None), daemon=True)
        t2 = threading.Thread(target=one, args=("p", proxy), daemon=True)
        t1.start()
        t2.start()
        t1.join(10)
        t2.join(10)
        direct, proxied = box.get("d"), box.get("p")
        if not direct and not proxied:
            return (L("出口 IP 对比"), "warn", L("直连和代理都取不到出口 IP（可能是网络断了）"))
        if not proxied:
            return (L("出口 IP 对比"), "bad" if leak_blocked() else "warn",
                    L("经代理取不到出口 IP（直连 %s）") % direct)
        if not direct:
            return (L("出口 IP 对比"), "info", L("代理出口 %s（直连查询失败，只列出代理侧）") % proxied)
        if direct == proxied:
            if core_cfg().get("enabled") or up_cfg().get("enabled", True):
                return (L("出口 IP 对比"), "warn", L("直连和经代理都是 %s —— 境外流量可能没走代理") % direct)
            return (L("出口 IP 对比"), "info", L("直连和经代理都是 %s（上游/节点都没开，属正常）") % direct)
        return (L("出口 IP 对比"), "ok", L("直连 %s → 经代理 %s（不同，代理已生效）") % (direct, proxied))

    def c_dns():
        cfg = dns_cfg()
        t0 = time.time()
        ip = None
        try:
            if RULES_ENGINE is not None:
                ip = RULES_ENGINE.resolve("www.baidu.com")
            else:
                ip = socket.gethostbyname("www.baidu.com")
        except Exception:
            ip = None
        ms = int((time.time() - t0) * 1000)
        srv = ""
        try:
            srv = urlparse(str(cfg.get("server") or "")).hostname or ""
        except Exception:
            srv = ""
        mode = L("安全 DNS · DoH %s") % (srv or "?") if cfg.get("safe") else L("系统 DNS")
        if ip:
            if cfg.get("safe"):
                return (L("DNS 解析"), "ok", L("www.baidu.com → %s（%s，%d ms）") % (ip, mode, ms))
            return (L("DNS 解析"), "warn", L("www.baidu.com → %s（%s，%d ms）；建议打开「安全 DNS」，否则域名查询会走本机 DNS")
                    % (ip, mode, ms))
        return (L("DNS 解析"), "bad", L("解析 www.baidu.com 失败（%s，%d ms）") % (mode, ms))

    funcs = [c_engine, c_sysproxy, c_pac, c_socks, c_exit, c_proxy_net, c_direct_net, c_ip_leak, c_dns]
    results = [None] * len(funcs)
    try:
        with ThreadPoolExecutor(max_workers=9) as ex:
            futs = [ex.submit(f) for f in funcs]
            for i, fu in enumerate(futs):
                try:
                    results[i] = fu.result(timeout=18)
                except Exception as e:
                    results[i] = (L("体检项 %d") % (i + 1), "warn", L("检查出错：%s") % e)
    except Exception as e:
        log("体检出错：%s" % e, "警告")
    return [r for r in results if r]


DEFAULT_HTTP_PORT = 8899
DEFAULT_PAC_PORT = 8765
DEFAULT_SOCKS_PORT = 1080
PAC_PORT = DEFAULT_PAC_PORT
_LISTEN_PORTS = set()
_LISTEN_PORTS_LOCK = threading.Lock()


def _register_listen_port(port):
    try:
        p = int(port)
    except Exception:
        return
    if 1 <= p <= 65535:
        with _LISTEN_PORTS_LOCK:
            _LISTEN_PORTS.add(p)


def _unregister_listen_port(port):
    try:
        p = int(port)
    except Exception:
        return
    with _LISTEN_PORTS_LOCK:
        _LISTEN_PORTS.discard(p)


class _ListenPortMixin:
    """服务真正监听成功后登记端口、关闭时注销，_own_ports() 不必到处硬编码端口。

    Windows 上禁用 SO_REUSEADDR 并改用 SO_EXCLUSIVEADDRUSE：SO_REUSEADDR 允许两个进程
    同时绑定同一端口（旧版本还在托盘运行、新版又启动时，两个实例各接一部分连接，
    表现为体检全乱、HTTPS/DoH 时好时坏）。独占绑定后第二个实例会直接绑定失败。
    """
    allow_reuse_address = os.name != "nt"
    _listen_port_registered = False

    def server_bind(self):
        self._listen_port_registered = False
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        super().server_bind()

    def server_activate(self):
        super().server_activate()
        try:
            _register_listen_port(self.server_address[1])
            self._listen_port_registered = True
        except Exception:
            pass

    def server_close(self):
        # 只注销本实例真正监听成功的端口；绑定失败触发的 server_close 不能删掉
        # 另一个正在监听同一端口的实例登记（否则 _own_ports 丢失，回环防护也会失效）。
        if getattr(self, "_listen_port_registered", False):
            try:
                _unregister_listen_port(self.server_address[1])
            except Exception:
                pass
            self._listen_port_registered = False
        super().server_close()


def _own_ports():
    """本程序自己的监听端口集合：统一取实际监听的服务地址 + 已登记端口 + 配置端口。
    上游扫描和自回环防护必须绕开这些端口，否则会把自己当上游形成死循环。"""
    ports = set()
    with _LISTEN_PORTS_LOCK:
        ports.update(_LISTEN_PORTS)
    for name in ("PROXY_SERVER", "PAC_SERVER", "SOCKS_SERVER"):
        srv = globals().get(name)
        addr = getattr(srv, "server_address", None) if srv is not None else None
        if isinstance(addr, (tuple, list)) and len(addr) >= 2:
            try:
                ports.add(int(addr[1]))
            except Exception:
                pass
    try:
        ports.add(int(globals().get("PROXY_PORT") or DEFAULT_HTTP_PORT))
    except Exception:
        ports.add(DEFAULT_HTTP_PORT)
    try:
        ports.add(int(globals().get("PAC_PORT") or DEFAULT_PAC_PORT))
    except Exception:
        ports.add(DEFAULT_PAC_PORT)
    if globals().get("SOCKS_SERVER") is not None:
        try:
            ports.add(int(globals().get("SOCKS_PORT") or DEFAULT_SOCKS_PORT))
        except Exception:
            pass
    return ports


def _startup_port_busy(port):
    """启动前探测：目标端口是否已经有别的进程在监听（常见是旧版本 SmartRoute 还在托盘）。"""
    try:
        return _tcp_open("127.0.0.1", int(port), 0.4)
    except Exception:
        return False


def _show_startup_message(text, title="SmartRoute 无法启动"):
    """启动早期失败时给用户一个可见提示（此时 GUI 还没建好）。"""
    try:
        if IS_WIN:
            ctypes.windll.user32.MessageBoxW(0, str(text), str(title), 0x10)
            return
    except Exception:
        pass
    try:
        print(text)
    except Exception:
        pass


def _is_self(host, port):
    try:
        return str(host) in ("127.0.0.1", "localhost", "::1") and int(port) in _own_ports()
    except Exception:
        return False


def _self_loop_blocked(host, port):
    """目标是不是「本程序自己的监听端口 + 本机回环地址」。

    请求经本机回环转发回自己的监听端口，会再被同一个代理入口处理一次：
    HTTP 代理会把同一条请求递归转发给自己，每转一次多一条连接/线程，直到资源耗尽。
    只有「自己的端口」且「目标是回环」才拦；外网主机上的同名端口照常放行。"""
    try:
        port_i = int(port)
    except (TypeError, ValueError):
        return False
    if port_i not in _own_ports():
        return False
    h = str(host or "").strip().strip("[]").lower()
    if not h:
        return False
    if h in ("localhost", "ip6-localhost") or h.endswith(".localhost"):
        return True
    try:
        if ipaddress.ip_address(h).is_loopback:
            return True
    except ValueError:
        pass
    # 域名：按当前 DNS 配置解析后再判断，避免「域名指向 127.0.0.1」绕过；
    # 安全 DNS 模式下走 RULES_ENGINE（DoH），不会因为这次判断泄漏系统 DNS 查询。
    dcfg = RULES.get("dns") if isinstance(RULES, dict) else None
    if isinstance(dcfg, dict) and dcfg.get("safe"):
        try:
            ip = RULES_ENGINE.resolve(h) if RULES_ENGINE is not None else None
            return bool(ip) and ipaddress.ip_address(ip).is_loopback
        except Exception:
            return False
    try:
        infos = socket.getaddrinfo(h, None, 0, socket.SOCK_STREAM)
    except Exception:
        return False
    addrs = []
    for info in infos:
        try:
            addrs.append(ipaddress.ip_address(info[4][0]))
        except (ValueError, IndexError, TypeError):
            continue
    return bool(addrs) and all(a.is_loopback for a in addrs)


def up_cfg():
    """上游代理配置（存在 rules.json 的 upstream 段）"""
    u = RULES.get("upstream")
    if not isinstance(u, dict):
        u = {}
        RULES["upstream"] = u
    u.setdefault("enabled", True)     # 上游总开关
    u.setdefault("mode", "auto")      # auto / manual
    u.setdefault("allow_fallback", True)  # 上游不通时是否允许直连（关掉=拦截，不暴露真实 IP）
    u.setdefault("profiles", [])
    u.setdefault("selected_profile", "")
    return u


def _upstream_profile_id(host, port, proto):
    return "%s|%s|%s" % (str(host).strip().lower(), int(port), str(proto).lower())


def upstream_profiles():
    """返回已保存的上游代理列表，并兼容旧版单个手动上游配置。"""
    u = up_cfg()
    raw = u.get("profiles")
    if not isinstance(raw, list):
        raw = []
    result, seen = [], set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            host = str(item.get("host") or "").strip()
            port = int(item.get("port") or 0)
            proto = str(item.get("proto") or "http").lower()
            if not host or not 1 <= port <= 65535 or proto not in ("http", "socks"):
                continue
            pid = _upstream_profile_id(host, port, proto)
            if pid in seen:
                continue
            seen.add(pid)
            result.append({
                "id": pid, "name": str(item.get("name") or "%s:%d" % (host, port)),
                "host": host, "port": port, "proto": proto,
                "auth_user": str(item.get("auth_user") or ""),
                "auth_pass": str(item.get("auth_pass") or ""),
                "health": str(item.get("health") or "unknown"),
                "latency_ms": item.get("latency_ms"),
                "checked_at": str(item.get("checked_at") or ""),
                "failures": max(0, int(item.get("failures") or 0)),
            })
        except (TypeError, ValueError):
            continue
    # 旧版手动上游迁移为一个可选配置，不丢失已有认证字段。
    if u.get("mode") == "manual" and u.get("host"):
        try:
            host = str(u["host"]).strip()
            port = int(u.get("http_port") or 10809)
            proto = str(u.get("proto") or "http").lower()
            pid = _upstream_profile_id(host, port, proto)
            if pid not in seen and proto in ("http", "socks") and 1 <= port <= 65535:
                result.insert(0, {
                    "id": pid, "name": "%s:%d" % (host, port),
                    "host": host, "port": port, "proto": proto,
                    "auth_user": str(u.get("auth_user") or ""),
                    "auth_pass": str(u.get("auth_pass") or ""),
                    "health": "unknown", "latency_ms": None,
                    "checked_at": "", "failures": 0,
                })
        except (TypeError, ValueError):
            pass
    return result


def save_upstream_profile(host, port, proto="http", name=None,
                          auth_user="", auth_pass=""):
    """新增或更新一个上游配置；相同端点更新认证信息而不重复创建。"""
    host = str(host or "").strip()
    port = int(port)
    proto = str(proto or "http").lower()
    if not host or not 1 <= port <= 65535 or proto not in ("http", "socks"):
        raise ValueError("上游地址、端口或协议无效")
    pid = _upstream_profile_id(host, port, proto)
    u = up_cfg()
    profiles = [p for p in upstream_profiles() if p["id"] != pid]
    old_profile = next((p for p in upstream_profiles() if p["id"] == pid), {})
    profiles.append({
        "id": pid, "name": str(name or "%s:%d (%s)" % (host, port, proto.upper())),
        "host": host, "port": port, "proto": proto,
        "auth_user": str(auth_user or ""), "auth_pass": str(auth_pass or ""),
        "health": old_profile.get("health", "unknown"),
        "latency_ms": old_profile.get("latency_ms"),
        "checked_at": old_profile.get("checked_at", ""),
        "failures": old_profile.get("failures", 0),
    })
    u["profiles"] = profiles[:100]
    u["selected_profile"] = pid
    u.update({"mode": "profile", "host": host, "http_port": port, "proto": proto})
    return pid


def select_upstream_profile(profile_id):
    u = up_cfg()
    for p in upstream_profiles():
        if p["id"] == profile_id:
            u.update({"mode": "profile", "selected_profile": p["id"],
                      "host": p["host"], "http_port": p["port"], "proto": p["proto"],
                      "auth_user": p["auth_user"], "auth_pass": p["auth_pass"]})
            return p
    raise ValueError("找不到指定的上游配置")


def remove_upstream_profile(profile_id):
    u = up_cfg()
    u["profiles"] = [p for p in upstream_profiles() if p["id"] != profile_id]
    if u.get("selected_profile") == profile_id:
        u["selected_profile"] = ""
        u["mode"] = "auto"
        u["host"] = "auto"
        u["http_port"] = 0


def update_upstream_profile_health(profile_id, ok, latency_ms=None, detail=""):
    """持久化上游健康状态；失败计数用于提示，不触发隐式切换。"""
    u = up_cfg()
    raw = u.get("profiles") if isinstance(u.get("profiles"), list) else []
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    updated = False
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            pid = _upstream_profile_id(item.get("host"), item.get("port"), item.get("proto", "http"))
        except (TypeError, ValueError):
            continue
        if pid != profile_id:
            continue
        item["health"] = "ok" if ok else "bad"
        item["latency_ms"] = int(latency_ms) if ok and latency_ms is not None else None
        item["checked_at"] = now
        item["last_error"] = "" if ok else str(detail or "连接失败")[:180]
        item["failures"] = 0 if ok else max(0, int(item.get("failures") or 0)) + 1
        updated = True
        break
    if updated:
        save_rules_quiet()
    return updated


def upstream_health_summary():
    """按可用性优先、延迟升序返回已检测的上游。"""
    profiles = upstream_profiles()
    return sorted(profiles, key=lambda p: (
        0 if p.get("health") == "ok" else 1 if p.get("health") == "unknown" else 2,
        p.get("latency_ms") if isinstance(p.get("latency_ms"), int) else 10 ** 9,
        p["name"].lower()))


def get_upstream():
    """唯一出口：任何时刻只有一个上游生效，绝不叠加。

    仲裁顺序
      1. 多功能订阅开关打开 → 独占。内核在跑就用它；内核没跑就返回 None
         （由 core_strict 拦截），绝不偷偷换别的出口 —— 否则就是「打架」。
      2. 多功能订阅关着 + 上游开关打开 → 手动固定 → 自动扫描结果
      3. 上游开关也关着 → 没有上游，需要走代理的请求直接直连（由你自觉）
    """
    c = core_cfg()
    if c.get("enabled"):
        if core_running():
            return ("127.0.0.1", int(c.get("http_port") or CORE_HTTP_PORT), "http")
        return None

    u = up_cfg()
    if not u.get("enabled", True):
        return None

    if u.get("mode") == "profile" and u.get("selected_profile"):
        for profile in upstream_profiles():
            if profile["id"] == u.get("selected_profile"):
                up = (profile["host"], profile["port"], profile["proto"])
                if not _is_self(up[0], up[1]):
                    return up
                return None
    if u.get("mode", "auto") == "manual" and u.get("host"):
        up = (u["host"], int(u.get("http_port") or 10809), str(u.get("proto") or "http").lower())
        if not _is_self(up[0], up[1]):
            return up
    if STATE.get("last_good"):
        up = (STATE["last_good"], int(STATE.get("port") or 7890), STATE.get("mode", "http"))
        if not _is_self(up[0], up[1]):
            return up
        STATE["last_good"] = None  # 存到自己是坏值，丢掉重扫
        try:
            save_state(STATE)
        except Exception:
            pass
    return None


def upstream_text():
    """一句话说明现在到底从哪儿出去（界面和日志共用）"""
    c = core_cfg()
    if c.get("enabled"):
        if core_running():
            return L("多功能订阅独占（本地 %d）") % int(c.get("http_port") or CORE_HTTP_PORT)
        return L("多功能订阅已开启但内核没在跑（已拦截，不会偷偷直连）")
    u = up_cfg()
    if not u.get("enabled", True):
        return L("上游已关闭（需要代理的流量直连）")
    up = get_upstream()
    if up:
        kind = {"http": L("HTTP 代理"), "socks": L("SOCKS 代理")}.get(str(up[2]).lower(), up[2])
        extra = (L("手动固定") if u.get("mode") == "manual" else
                 L("手动选择") if u.get("mode") == "profile" else L("自动扫描"))
        return L("%s:%s（%s · %s）") % (up[0], up[1], kind, extra)
    return (L("未发现可用上游（已拦截，不会直连）") if leak_blocked()
            else L("未发现可用上游，境外网站暂时直连"))


def dns_cfg():
    """DNS 配置（rules.json 的 dns 段）。safe=True 时域名经代理 DoH 解析，防 DNS 泄漏"""
    d = RULES.get("dns")
    if not isinstance(d, dict):
        d = {}
        RULES["dns"] = d
    d.setdefault("safe", False)
    d.setdefault("server", "https://1.1.1.1/dns-query")
    d.setdefault("via_proxy", True)
    return d


def guard_cfg():
    """系统代理守护：系统代理被其它软件改掉后自动接管回来"""
    g = RULES.get("guard")
    if not isinstance(g, dict):
        g = {}
        RULES["guard"] = g
    g.setdefault("enabled", True)
    return g


def update_cfg():
    """在线更新（只检查、提示，是否升级由用户决定，不自动安装）"""
    u = RULES.get("update")
    if not isinstance(u, dict):
        u = {}
        RULES["update"] = u
    u.setdefault("manifest", UPDATE_MANIFEST)
    u.setdefault("auto_check", False)
    u.setdefault("last_check", 0)
    u.setdefault("latest", "")
    u.setdefault("latest_info", {})
    return u


def cached_new_update():
    """上次检查已记录到的新版本（纯本地判断，不联网）。返回 (version, info)，没有则 ("", {})"""
    uc = update_cfg()
    info = uc.get("latest_info")
    ver = str(uc.get("latest") or "")
    if isinstance(info, dict) and info.get("version"):
        ver = str(info.get("version"))
    try:
        is_new = bool(ver) and _ver_tuple(ver) > _ver_tuple(APP_VERSION)
    except Exception:
        is_new = False
    if not is_new:
        return "", {}
    return ver, (info if isinstance(info, dict) and str(info.get("version") or "") == ver else {})


# ============================================================
# 多功能订阅（融合 v2rayN 的节点能力）
# 不再依赖 v2rayN 界面：自己解析分享链接 → 生成内核配置 → 启动内核 → 当作上游
# 支持 vmess / vless（含 reality）/ trojan / shadowsocks / socks / http
# ============================================================
CORE_HTTP_PORT = 20809
CORE_SOCKS_PORT = 20808
CORE_DIR = BASE / "核心"
_CORE_PROC = None
_CORE_LOCK = threading.Lock()
# 节点切换互斥（独立于内核启停锁）：看护线程 / 启动线程 / GUI 手动切换共用。
# 不可重入：持有期间再次切换会被直接跳过，杜绝递归切换。
_NODE_SWITCH_LOCK = threading.Lock()
_CORE_EXE = None
CORE_ERR = ""
CORE_ERR_HINT = []


def core_cfg():
    """多功能订阅配置（存在 rules.json 的 core 段）"""
    c = RULES.get("core")
    if not isinstance(c, dict):
        c = {}
        RULES["core"] = c
    c.setdefault("enabled", False)
    c.setdefault("node", {})
    c.setdefault("http_port", CORE_HTTP_PORT)
    c.setdefault("socks_port", CORE_SOCKS_PORT)
    c.setdefault("exe", "")
    c.setdefault("allow_fallback", False)
    c.setdefault("link", "")
    c.setdefault("sub_url", "")
    c.setdefault("history", [])       # 用过的订阅 / 节点链接，可手动挑回来
    c.setdefault("pool", [])          # 订阅节点池（自动换节点用）
    c.setdefault("pool_url", "")      # 节点池对应的订阅地址（本地缓存归属）
    c.setdefault("pool_idx", 0)
    c.setdefault("auto_switch", True)  # 节点不通自动换下一个
    c.setdefault("auto_refresh", False)  # 定时重新拉订阅
    c.setdefault("refresh_min", 60)
    c.setdefault("last_fetch", 0)
    return c


def core_strict():
    """多功能订阅开关一打开就进严格模式：走代理的请求只许从这个节点出去。

    注意这里**不看内核是否在跑**。如果内核挂了却放行直连，用户以为在用节点，
    实际暴露真实 IP —— 那正是最危险的情况。内核挂了就拦截并写日志，
    想临时救急可以勾「节点不通时允许直连」。"""
    c = core_cfg()
    return bool(c.get("enabled") and not c.get("allow_fallback"))


def leak_blocked():
    """走代理的请求在「出口不可用」时，是否必须拦截而不是悄悄直连。

    - 多功能订阅开着：独占，只看它自己的「允许直连」开关（core_strict）。
    - 多功能订阅关着、用上游：看「上游不通时允许直连」开关（默认开，保持老行为）。
    """
    c = core_cfg()
    if c.get("enabled"):
        return core_strict()
    u = up_cfg()
    return bool(u.get("enabled", True) and not u.get("allow_fallback", True))


def build_pac():
    """PAC 每次请求时实时生成：严格模式下不给 DIRECT 兜底，
    避免代理挂了浏览器悄悄直连（那等于分流没接管）。"""
    port = globals().get("PROXY_PORT", 8899)
    if core_strict():
        tail = "PROXY 127.0.0.1:%d" % port
    else:
        tail = "PROXY 127.0.0.1:%d; DIRECT" % port
    dcfg = RULES.get("dns") if isinstance(RULES, dict) else None
    safe_dns = isinstance(dcfg, dict) and bool(dcfg.get("safe"))
    # safe DNS 模式不让 PAC 把普通主机名绕过本地代理，否则浏览器会自行查询系统 DNS。
    local_rule = ('if (host === "localhost" || host === "127.0.0.1") return "DIRECT";'
                  if safe_dns else
                  'if (isPlainHostName(host) || host === "localhost" || host === "127.0.0.1") return "DIRECT";')
    return ("""function FindProxyForURL(url, host) {
  %s
  var isIPv4 = /^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host);
  if (isIPv4 && (isInNet(host, "10.0.0.0", "255.0.0.0") ||
                 isInNet(host, "172.16.0.0", "255.240.0.0") ||
                 isInNet(host, "192.168.0.0", "255.255.0.0") ||
                 isInNet(host, "169.254.0.0", "255.255.0.0"))) return "DIRECT";
  return "%s";
}
""" % (local_rule, tail)).encode("utf-8")


def _port_free(port):
    """端口真空闲才算，避免新内核起不来却误判成功"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", int(port)))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def _pick_free_ports(start=20809, span=60):
    for p in range(int(start), int(start) + span):
        if _port_free(p) and _port_free(p + 1):
            return p, p + 1
    return 0, 0


def _proc_exe_path(pid):
    if not IS_WIN:
        return ""
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED_INFORMATION
        if not h:
            return ""
        buf = ctypes.create_unicode_buffer(1024)
        size = ctypes.c_uint32(1024)
        ok = k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size))
        k32.CloseHandle(h)
        return buf.value if ok else ""
    except Exception:
        return ""


def reap_stale_core():
    """清理失效 PID 标记；不按进程名或可执行文件路径批量终止进程。

    core.pid 只记录 PID，无法证明该 PID 仍是本程序创建的进程（可能已被系统
    回收并复用）。为避免误杀用户手动启动的 Xray 或同目录其它实例，孤儿进程
    不在这里强制结束；端口探测会为新内核选择可用端口。
    """
    pid_file = CORE_DIR / "core.pid"
    try:
        pid_file.unlink()
    except FileNotFoundError:
        pass
    except Exception as e:
        log("清理旧内核 PID 标记失败：%s" % e, "警告")


def _b64d(s):
    """宽松 base64 解码：自动补 padding、兼容 urlsafe"""
    s = str(s).strip().replace("\r", "").replace("\n", "")
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s)


def _qs(u):
    out = {}
    for k, v in parse_qsl(u.query, keep_blank_values=True):
        out[k.lower()] = v
    return out


def _node_base(proto, remark, host, port):
    return {
        "proto": proto, "remark": remark or "", "host": host or "",
        "port": int(port or 0), "id": "", "pass": "", "aid": 0, "scy": "auto",
        "flow": "", "net": "tcp", "type": "none", "path": "", "ws_host": "",
        "sni": "", "alpn": "", "fp": "", "pbk": "", "sid": "", "spx": "",
        "tls": False, "sec": "none", "method": "", "service": "",
    }


def parse_share_link(raw):
    """解析分享链接，返回节点字典。看不懂的链接直接给中文提示。"""
    s = (raw or "").strip().replace("\r", "").replace("\n", "")
    if not s:
        raise ValueError("请先粘贴节点链接")
    low = s.lower()

    # ---------- vmess:// ----------
    if low.startswith("vmess://"):
        try:
            d = json.loads(_b64d(s[8:]).decode("utf-8", "ignore"))
        except Exception:
            raise ValueError("vmess 链接解析失败，请确认链接是完整的（vmess:// 后面那一长串）")
        n = _node_base("vmess", str(d.get("ps") or ""), str(d.get("add") or ""),
                       d.get("port") or 443)
        n["id"] = str(d.get("id") or "").strip()
        n["aid"] = int(str(d.get("aid") or 0) or 0)
        n["scy"] = str(d.get("scy") or "auto") or "auto"
        n["net"] = str(d.get("net") or "tcp") or "tcp"
        n["type"] = str(d.get("type") or "none") or "none"
        n["path"] = str(d.get("path") or "")
        n["ws_host"] = str(d.get("host") or "")
        n["sni"] = str(d.get("sni") or "")
        n["alpn"] = str(d.get("alpn") or "")
        n["fp"] = str(d.get("fp") or "")
        tls = str(d.get("tls") or "").lower()
        n["tls"] = tls in ("tls", "reality", "xtls")
        n["sec"] = "reality" if tls == "reality" else ("tls" if n["tls"] else "none")
        n["pbk"] = str(d.get("pbk") or "")
        n["sid"] = str(d.get("sid") or "")
        if not n["host"] or not n["id"]:
            raise ValueError("vmess 链接里缺少服务器地址或 UUID")
        n["sni"] = n["sni"] or n["ws_host"] or n["host"]
        return n

    # ---------- vless:// ----------
    if low.startswith("vless://"):
        u = urlparse(s)
        q = _qs(u)
        n = _node_base("vless", unquote(u.fragment or ""), u.hostname or "", u.port or 443)
        n["id"] = unquote(u.username or "").strip()
        n["flow"] = q.get("flow", "") or ""
        n["net"] = q.get("type", "") or "tcp"
        n["type"] = q.get("headerType", "") or "none"
        n["path"] = q.get("path", "") or ""
        n["ws_host"] = q.get("host", "") or ""
        n["sni"] = q.get("sni", "") or q.get("peer", "") or ""
        n["alpn"] = q.get("alpn", "") or ""
        n["fp"] = q.get("fp", "") or ""
        n["pbk"] = q.get("pbk", "") or ""
        n["sid"] = q.get("sid", "") or ""
        n["spx"] = q.get("spx", "") or ""
        n["service"] = q.get("servicename", "") or ""
        n["sec"] = (q.get("security", "") or "none").lower()
        n["tls"] = n["sec"] in ("tls", "reality", "xtls")
        if not n["host"] or not n["id"]:
            raise ValueError("vless 链接里缺少服务器地址或 UUID")
        n["sni"] = n["sni"] or n["ws_host"] or n["host"]
        return n

    # ---------- trojan:// ----------
    if low.startswith("trojan://"):
        u = urlparse(s)
        q = _qs(u)
        n = _node_base("trojan", unquote(u.fragment or ""), u.hostname or "", u.port or 443)
        n["pass"] = unquote(u.username or u.password or "").strip()
        n["net"] = q.get("type", "") or "tcp"
        n["path"] = q.get("path", "") or ""
        n["ws_host"] = q.get("host", "") or ""
        n["sni"] = q.get("sni", "") or q.get("peer", "") or ""
        n["alpn"] = q.get("alpn", "") or ""
        n["fp"] = q.get("fp", "") or ""
        n["service"] = q.get("servicename", "") or ""
        n["sec"] = (q.get("security", "") or "tls").lower()
        n["tls"] = n["sec"] in ("tls", "reality", "xtls")
        n["pbk"] = q.get("pbk", "") or ""
        n["sid"] = q.get("sid", "") or ""
        if not n["host"] or not n["pass"]:
            raise ValueError("trojan 链接里缺少服务器地址或密码")
        n["sni"] = n["sni"] or n["host"]
        return n

    # ---------- ss:// ----------
    if low.startswith("ss://"):
        u = urlparse(s)
        remark = unquote(u.fragment or "")
        host, port = u.hostname or "", int(u.port or 0)
        method = password = ""
        if u.username and host:
            try:
                dec = _b64d(unquote(u.username)).decode("utf-8", "ignore")
                if ":" in dec:
                    method, password = dec.split(":", 1)
            except Exception:
                pass
        if not method:
            body = s[5:].split("#")[0].split("?")[0]
            try:
                dec = _b64d(body).decode("utf-8", "ignore")
                mp, _, hp = dec.rpartition("@")
                method, _, password = mp.partition(":")
                host, _, ps = hp.rpartition(":")
                port = int(ps)
            except Exception:
                raise ValueError("ss 链接解析失败，请确认是完整的 ss:// 链接")
        n = _node_base("shadowsocks", remark, host, port)
        n["method"] = method.strip()
        n["pass"] = password
        if not n["host"] or not n["method"]:
            raise ValueError("ss 链接里缺少服务器地址或加密方式")
        return n

    # ---------- socks / http 直连型 ----------
    for pre, proto in (("socks5://", "socks"), ("socks://", "socks"), ("http://", "http")):
        if low.startswith(pre):
            u = urlparse(s)
            default_port = 1080 if proto == "socks" else 8080
            n = _node_base(proto, unquote(u.fragment or ""), u.hostname or "", u.port or default_port)
            if u.username:
                n["pass"] = unquote(u.username) + ":" + unquote(u.password or "")
            if not n["host"]:
                raise ValueError("链接里缺少服务器地址")
            return n

    raise ValueError("暂不认识这个链接。支持 vmess / vless / trojan / ss / socks5 开头的分享链接")


# ============================================================
# 订阅链接（机场那种 https://.../subscribe?token=... ）
# 多数机场按 User-Agent 决定返回什么：
#   不带 UA / 浏览器 UA → 只回一条「剩余流量」提示节点
#   带 v2rayN 的 UA     → 回完整节点列表（base64 包着一串分享链接）
# ============================================================
SUB_UA = "v2rayN/6.42"

# 机场广告 / 信息节点的名字特征（「剩余流量 34.51 GB」「官方群组 @xxx」之类）
AD_WORDS = ("剩余流量", "剩余", "到期", "过期", "官网", "群组", "机器人", "客服",
            "续费", "套餐", "购买", "重置", "Traffic", "traffic", "Expire", "expire")


def is_sub_url(text):
    t = (text or "").strip().lower()
    return t.startswith("http://") or t.startswith("https://")


def _clean_proxy_env():
    """剔除环境里的代理变量。子进程（curl）会无脑读 HTTP_PROXY/HTTPS_PROXY，
    系统上任何别的软件留下的代理设置都会把订阅请求带偏（curl 退出码 5 就是它）。"""
    e = dict(os.environ)
    for k in list(e.keys()):
        if k.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy",
                         "ftp_proxy", "socks_proxy"):
            e.pop(k, None)
    return e


def _curl_fetch(url, timeout=25, proxy=None):
    """用系统 curl 拉一次。有些机场对 Python 的 TLS 指纹限速/挂起，
    curl 反而稳定，所以做成 urllib 失败时的兜底。
    proxy 指定时才走代理，否则强制直连（避免继承系统里的代理环境变量）。"""
    exe = shutil.which("curl")
    if not exe:
        raise RuntimeError("找不到 curl")
    args = [exe, "-q", "-sS", "-L", "--max-time", str(timeout), "-A", SUB_UA]
    if proxy:
        args += ["-x", proxy, "--noproxy", ""]
    else:
        # 双保险：就算环境里还残留代理变量，直连这条也不许 curl 去读
        args += ["--noproxy", "*"]
    args.append(url)
    p = subprocess.run(
        args, capture_output=True, timeout=timeout + 8,
        env=_clean_proxy_env(),
        creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
    if p.returncode != 0:
        tip = {5: "无法解析代理（环境里的代理设置失效）",
               6: "无法解析域名（DNS 有问题）",
               7: "连不上服务器",
               28: "超时"}.get(p.returncode, "")
        raise RuntimeError("curl 返回码 %d%s：%s"
                           % (p.returncode, "（" + tip + "）" if tip else "",
                              p.stderr.decode("utf-8", "ignore")[:120]))
    return p.stdout.decode("utf-8", "ignore")


def fetch_subscription(url, timeout=25):
    """拉订阅。三条路兜底：urllib 直连 / curl 直连 / curl 经本机分流引擎。
    先按分流规则选路（国内先直连更快，海外先走引擎不等超时），失败自动换下一条。
    全程不吃 HTTP_PROXY 环境变量，避免被其它软件的代理设置带偏。"""
    def urllib_direct():
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, headers={"User-Agent": SUB_UA, "Accept": "*/*"})
        with opener.open(req, timeout=timeout) as r:
            raw = r.read()
        return raw.decode("utf-8-sig", "ignore")

    def urllib_via():
        px = "http://127.0.0.1:%d" % PROXY_PORT
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": px, "https": px}))
        req = urllib.request.Request(url, headers={"User-Agent": SUB_UA, "Accept": "*/*"})
        with opener.open(req, timeout=timeout) as r:
            raw = r.read()
        return raw.decode("utf-8-sig", "ignore")

    px = "http://127.0.0.1:%d" % PROXY_PORT
    via = ("经分流引擎", lambda: _curl_fetch(url, timeout, proxy=px))
    via_py = ("经分流引擎(内置)", urllib_via)
    direct = ("直连", urllib_direct)
    curl = ("curl", lambda: _curl_fetch(url, timeout))
    steps = ([via, via_py, direct, curl] if _route_for_url(url) == "proxy"
             else [direct, curl, via, via_py])
    errors = []
    for name, fn in steps:
        try:
            return fn()
        except Exception as e:
            errors.append("%s：%s" % (name, e))
    raise RuntimeError("订阅拉取失败：%s" % " / ".join(errors))


def parse_subscription(text):
    """订阅内容 → 节点列表。
    支持 base64 包裹的分享链接（v2rayN 通用格式）与明文逐行链接。
    Clash / sing-box 的 YAML 不是分享链接，返回空列表由上层给提示。"""
    t = (text or "").strip()
    if not t:
        return []
    if "://" not in t:
        try:
            dec = _b64d(t).decode("utf-8", "ignore")
        except Exception:
            dec = ""
        if "://" in dec:
            t = dec
    if "proxies:" in t or "outbounds:" in t:
        return []
    nodes = []
    seen = set()
    dead = {"", "0.0.0.0", "127.0.0.1", "localhost", "::", "::1"}
    for line in t.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if "://" not in line:
            continue
        try:
            n = parse_share_link(line)
        except Exception:
            continue
        # 机场常塞「剩余流量 / 官方群组」这类广告节点，地址是 0.0.0.0 或本机，直接扔掉
        if str(n.get("host") or "").strip().lower() in dead:
            continue
        # 有些广告节点也填了真地址（名字叫「剩余流量 34GB」），靠名字再筛一道
        if any(k in str(n.get("remark") or "") for k in AD_WORDS):
            continue
        try:
            if int(n.get("port") or 0) <= 0:
                continue
        except Exception:
            continue
        # 端点相同不代表节点相同：凭据、传输方式、TLS/Reality 参数不同必须保留。
        identity = {k: v for k, v in n.items() if k not in ("remark", "link")}
        key = json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if key in seen:
            continue
        seen.add(key)
        n["link"] = line
        nodes.append(n)
    return nodes


def node_label(n, i):
    remark = (n.get("remark") or "").strip() or "（无名节点）"
    return "%02d. %s    [%s]  %s:%s" % (
        i + 1, remark, str(n.get("proto") or "?").upper(),
        n.get("host"), n.get("port"))


def node_summary(node):
    """一句话说明这个节点，给界面显示用"""
    if not node or not node.get("host"):
        return L("还没有配置节点")
    proto = {"vmess": "VMess", "vless": "VLESS", "trojan": "Trojan",
             "shadowsocks": "SS", "socks": "SOCKS", "http": "HTTP"}.get(node.get("proto"), L("未知"))
    bits = [proto, "%s:%s" % (node.get("host"), node.get("port"))]
    if node.get("net") and node.get("net") != "tcp":
        bits.append(node["net"])
    if node.get("pbk"):
        bits.append("reality")
    elif node.get("tls"):
        bits.append("TLS")
    if node.get("sni") and node.get("net") in ("ws", "h2", "grpc"):
        bits.append("SNI " + node["sni"])
    if node.get("remark"):
        bits.append(node["remark"])
    return " · ".join(bits)


# ------------------------------------------------------------
# 历史记录 + 节点池（自动换节点 / 自动刷新订阅的地基）
# ------------------------------------------------------------
HIST_MAX = 20


def _hist_key(kind, url):
    return "%s|%s" % (kind, (url or "").strip())


def hist_push(kind, url, name="", count=0):
    """把用过的订阅地址 / 节点链接记进历史：同一个地址只留最新一条，最多 20 条"""
    url = (url or "").strip()
    if not url:
        return
    c = core_cfg()
    h = [x for x in (c.get("history") or []) if isinstance(x, dict)]
    h = [x for x in h if _hist_key(x.get("kind"), x.get("url")) != _hist_key(kind, url)]
    h.insert(0, {"kind": kind, "url": url, "name": name or "", "count": int(count or 0),
                 "ts": time.strftime("%Y-%m-%d %H:%M")})
    c["history"] = h[:HIST_MAX]
    try:
        save_rules_quiet()
    except Exception:
        pass


def hist_items():
    """历史列表（新的在前），附一句可读说明"""
    c = core_cfg()
    out = []
    for x in (c.get("history") or []):
        if not isinstance(x, dict) or not x.get("url"):
            continue
        kind = x.get("kind") or ("sub" if is_sub_url(x.get("url")) else "link")
        url = x["url"]
        if kind == "sub":
            label = "订阅 %s  ·  %d 个节点  ·  %s" % (
                x.get("name") or _sub_name(url), int(x.get("count") or 0), x.get("ts") or "")
        else:
            label = "节点 %s  ·  %s" % (x.get("name") or _link_brief(url), x.get("ts") or "")
        out.append((kind, url, label))
    return out


def _sub_name(url):
    try:
        return urlparse(url).hostname or "未知订阅"
    except Exception:
        return "未知订阅"


def _link_brief(url):
    try:
        n = parse_share_link(url)
        return "%s %s:%s" % (str(n.get("proto") or "").upper(), n.get("host"), n.get("port"))
    except Exception:
        try:
            return urlparse(url).hostname or "未知节点"
        except Exception:
            return "未知节点"


def pool_set(nodes, keep_current=None):
    """把订阅解析出的节点存进池子，供自动换节点用。
    keep_current=(host, port) 时保留当前节点在池中的优先位置。"""
    c = core_cfg()
    pool = [n for n in (nodes or []) if isinstance(n, dict) and n.get("host")]
    idx = 0
    if keep_current:
        for i, n in enumerate(pool):
            if (n.get("host"), int(n.get("port") or 0)) == keep_current:
                idx = i
                break
    c["pool"] = pool[:60]
    c["pool_idx"] = idx
    c["last_fetch"] = int(time.time())
    try:
        save_rules_quiet()
    except Exception:
        pass
    return len(c["pool"])


def pool_nodes():
    c = core_cfg()
    return [n for n in (c.get("pool") or []) if isinstance(n, dict) and n.get("host")]


def _current_key():
    n = core_cfg().get("node") or {}
    return (n.get("host"), int(n.get("port") or 0)) if n.get("host") else None


def _fallback_subscriptions(tries_subs=2, per_sub=3):
    """当前订阅的节点全挂了：翻历史里的其它订阅，各挑前几个节点试一遍。
    这样「自动换」不只换节点，也能换到另一个订阅上去。"""
    c = core_cfg()
    cur = (c.get("sub_url") or "").strip()
    subs = [u for (k, u, _l) in hist_items() if k == "sub" and u.strip() != cur]
    if not subs:
        return False
    for url in subs[:tries_subs]:
        try:
            nodes = parse_subscription(fetch_subscription(url))
        except Exception as e:
            log("备用订阅拉取失败：%s" % e, "警告")
            continue
        if not nodes:
            log("备用订阅里没解析出节点：%s" % _sub_name(url), "警告")
            continue
        n = pool_set(nodes)
        c["sub_url"] = url
        c["link"] = url
        hist_push("sub", url, _sub_name(url), n)
        log("当前订阅没可用节点，改试备用订阅：%s（%d 个节点）" % (_sub_name(url), n), "自动")
        for node in nodes[:per_sub]:
            c["node"] = node
            if start_core(node) and test_core()[0]:
                save_rules_quiet()
                log("已换到备用订阅的节点：%s" % node_summary(node), "自动")
                notify_ui()
                return True
            stop_core()
    return False


def _precheck_nodes(nodes, timeout=1.6):
    """并发 TCP 预检节点服务器端口，返回同序的 True/False。

    只是用来排除「服务器端口都连不上」的节点——省得为它起内核再等 10 秒测试超时。
    预检通过的节点仍要走后续真实内核+出网测试。"""
    results = [False] * len(nodes)

    def one(idx, n):
        host = (n or {}).get("host")
        try:
            port = int((n or {}).get("port") or 0)
        except Exception:
            port = 0
        if not host or not port:
            return
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            s.close()
            results[idx] = True
        except Exception:
            pass

    ths = [threading.Thread(target=one, args=(i, n), daemon=True)
           for i, n in enumerate(nodes)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout + 1.2)
    return results


def switch_node(reason="", manual_index=None):
    """换到节点池里的下一个节点（manual_index 指定则直接切到那个）。
    整段流程（候选预检 / 启动内核 / 真实测试 / 失败回滚）都在 _NODE_SWITCH_LOCK 下：
    看护线程、启动线程、GUI 手动切换共用同一把锁；拿不到锁立刻跳过，不排队。
    锁不可重入：持有锁时再次调用 switch_node 直接返回 False，不会递归切换。"""
    if not _NODE_SWITCH_LOCK.acquire(blocking=False):
        log("已有节点切换/测试在进行，跳过本次切换（%s）" % (reason or "自动"), "自动")
        return False
    try:
        return _switch_node_locked(reason=reason, manual_index=manual_index)
    finally:
        _NODE_SWITCH_LOCK.release()


def _switch_node_locked(reason="", manual_index=None):
    """调用方必须已持有 _NODE_SWITCH_LOCK；依次试节点，第一个能真正出网的才算成功。"""
    c = core_cfg()
    pool = pool_nodes()
    if not pool:
        log("节点池是空的，没法自动换节点（先拉一次订阅）", "警告")
        return False
    if manual_index is not None:
        order = [int(manual_index)]
    else:
        start = int(c.get("pool_idx") or 0)
        order = [(start + k) % len(pool) for k in range(len(pool))]
    cand = [i for i in order if 0 <= i < len(pool)]
    # 先并发探一下服务器端口，明显不通的直接跳过；全不通就不做过滤，照旧逐个实测
    alive = _precheck_nodes([pool[i] for i in cand])
    quick = [i for i, ok in zip(cand, alive) if ok]
    if quick and len(quick) < len(cand):
        log("预检：%d 个节点里 %d 个服务器连不上，已跳过" % (len(cand), len(cand) - len(quick)),
            "自动")
    test_order = quick or cand
    orig_node = dict(c.get("node") or {})
    orig_idx = int(c.get("pool_idx") or 0)
    orig_sub_url, orig_link = c.get("sub_url"), c.get("link")
    orig_pool = list(c.get("pool") or [])
    orig_pool_url, orig_last_fetch = c.get("pool_url"), c.get("last_fetch")
    # 仅当切换前内核正在运行，失败回滚时才重新拉起旧节点。
    was_running = core_running()
    for i in test_order:
        node = pool[i]
        if manual_index is None and _current_key() == (node.get("host"), int(node.get("port") or 0)):
            continue
        log("切换节点：%s（%s）" % (node_summary(node), reason or "手动"), "自动")
        c["node"] = node
        c["pool_idx"] = i
        if start_core(node):
            ok, msg = test_core()
            if ok:
                save_rules_quiet()
                log("已切换到可用节点：%s" % node_summary(node), "自动")
                notify_ui()
                return True
            log("这个节点连不通（%s），继续试下一个" % msg, "警告")
        stop_core()
    # 一个都连不上：先翻历史里的其它订阅试试，还不行就退回原配置
    if manual_index is None and _fallback_subscriptions():
        return True
    c["node"] = orig_node
    c["pool_idx"] = orig_idx
    c["sub_url"] = orig_sub_url
    c["link"] = orig_link
    c["pool"] = orig_pool
    c["pool_url"] = orig_pool_url
    c["last_fetch"] = orig_last_fetch
    save_rules_quiet()
    if was_running and orig_node.get("host"):
        if start_core(orig_node):
            restored, restore_msg = test_core()
            if restored:
                log("候选节点均失败，已恢复原节点并重新验证通过", "警告")
            else:
                stop_core()
                log("候选节点均失败；原节点重启后仍不可用：%s" % restore_msg, "错误")
        else:
            log("候选节点均失败；原节点重启失败：%s" % CORE_ERR, "错误")
    else:
        stop_core()
    notify_ui()
    log("节点池里没有一个能连上，备用订阅也没成功。已恢复原节点配置", "错误")
    return False


# ------------------------------------------------------------
# 后台看护：节点失效自动换节点 / 定时刷新订阅 / 上游掉了自动重扫
# ------------------------------------------------------------
WATCH_INTERVAL = 40
WATCH = {"fails": 0, "last_refresh": 0, "busy": False}
UI_DIRTY = [False]          # 后台改了状态就置位，由界面每秒自检刷新（避免跨线程碰 tk）


def notify_ui():
    """告诉界面「状态变了，刷一把」。真正的刷新在界面线程里做。"""
    UI_DIRTY[0] = True


def _watchdog_once():
    c = core_cfg()

    # 1) 多功能订阅开着：定期探活，连续两次不通就换节点
    if c.get("enabled"):
        if not core_running():
            # 起不来就退避重试，别每 40 秒刷一遍失败日志
            wave = min(int(WATCH.get("starts") or 0), 3)
            if time.time() - float(WATCH.get("last_start") or 0) < 40 * (2 ** wave):
                return
            WATCH["last_start"] = time.time()
            ok = start_core(c.get("node"))
            WATCH["starts"] = 0 if ok else wave + 1
            WATCH["fails"] = 0
            notify_ui()
            if not ok and c.get("auto_switch") and pool_nodes():
                switch_node("内核没在跑")
            return
        ok, msg = test_core(timeout=8)
        if ok:
            if WATCH["fails"]:
                log("节点恢复正常", "自动")
            WATCH["fails"] = 0
        else:
            WATCH["fails"] += 1
            log("节点探活失败（第 %d 次）：%s" % (WATCH["fails"], msg), "警告")
            if WATCH["fails"] >= 2:
                WATCH["fails"] = 0
                if c.get("auto_switch"):
                    if not switch_node("连续两次连不通"):
                        stop_core()
                        notify_ui()
                else:
                    log("节点不通，但「自动换节点」没开。去面板换一个，或勾上它", "警告")
        # 2) 定时刷新订阅
        if c.get("auto_refresh") and c.get("sub_url"):
            gap = max(5, int(c.get("refresh_min") or 60)) * 60
            if time.time() - int(c.get("last_fetch") or 0) >= gap:
                log("到点了，重新拉一次订阅看看有没有新节点", "自动")
                refresh_subscription()
        return

    # 3) 多功能订阅关着：上游是自动模式却没上游，就重扫一次
    u = up_cfg()
    if u.get("enabled", True) and u.get("mode", "auto") == "auto" and not get_upstream():
        scan_upstream(quick=True)


def refresh_subscription(quiet=False):
    """重新拉订阅，更新节点池。当前用的节点还在就继续用，不在就换成第一个能用的"""
    c = core_cfg()
    url = (c.get("sub_url") or "").strip()
    if not is_sub_url(url):
        if not quiet:
            log("还没填过订阅地址，没法自动刷新", "警告")
        return 0
    try:
        text = fetch_subscription(url)
        nodes = parse_subscription(text)
    except Exception as e:
        log("订阅刷新失败：%s" % e, "警告")
        return 0
    if not nodes:
        log("订阅这次没解析出节点（机场可能改格式了）", "警告")
        return 0
    n = pool_set(nodes, keep_current=_current_key())
    c["pool_url"] = url
    try:
        save_rules_quiet()
    except Exception:
        pass
    hist_push("sub", url, _sub_name(url), n)
    log("订阅已刷新：%d 个节点，当前节点排在池子第 %d 位（自动换节点会从它往后试）"
        % (n, int(c.get("pool_idx") or 0) + 1), "自动")
    return n


def start_watchdog():
    """常驻看护线程。所有异常都吞掉，绝不因为看护把主程序搞崩"""
    def run():
        time.sleep(8)          # 启动完再开始，别和启动流程抢
        while True:
            if WATCH["busy"]:
                time.sleep(WATCH_INTERVAL)
                continue
            WATCH["busy"] = True
            try:
                _watchdog_once()
            except Exception as e:
                log("看护线程异常：%s" % e, "警告")
            finally:
                WATCH["busy"] = False
            time.sleep(WATCH_INTERVAL)

    threading.Thread(target=run, daemon=True).start()


def build_xray_config(node, http_port, socks_port):
    """按节点生成 xray 配置：两个本地入口（HTTP+SOCKS），一个节点出口"""
    try:
        CORE_DIR.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    proto = node.get("proto", "vmess")
    host, port = node.get("host", ""), int(node.get("port") or 443)
    if not host:
        raise ValueError("节点缺少服务器地址")

    if node.get("pbk"):
        sec = "reality"
    elif node.get("tls"):
        sec = "tls"
    else:
        sec = "none"

    ob = {"tag": "proxy", "protocol": proto}
    if proto == "vmess":
        ob["settings"] = {"vnext": [{"address": host, "port": port, "users": [{
            "id": node.get("id", ""), "alterId": int(node.get("aid") or 0),
            "security": node.get("scy") or "auto"}]}]}
    elif proto == "vless":
        user = {"id": node.get("id", ""), "encryption": "none"}
        if node.get("flow"):
            user["flow"] = node["flow"]
        ob["settings"] = {"vnext": [{"address": host, "port": port, "users": [user]}]}
    elif proto == "trojan":
        ob["settings"] = {"servers": [{"address": host, "port": port,
                                       "password": node.get("pass", "")}]}
    elif proto == "shadowsocks":
        ob["settings"] = {"servers": [{"address": host, "port": port,
                                       "method": node.get("method") or "aes-256-gcm",
                                       "password": node.get("pass", "")}]}
    elif proto in ("socks", "http"):
        server = {"address": host, "port": port}
        # 分享链接把用户名和密码存为 user:pass；无认证节点不生成 users 字段。
        credential = str(node.get("pass") or "")
        if credential:
            user, sep, password = credential.partition(":")
            if not sep:
                user, password = credential, ""
            if user:
                server["users"] = [{"user": user, "pass": password}]
        ob["settings"] = {"servers": [server]}
    else:
        raise ValueError("不支持的内核协议：" + proto)

    net = node.get("net") or "tcp"
    stream = {"network": net}
    if net == "ws":
        ws = {"path": node.get("path") or "/"}
        if node.get("ws_host"):
            ws["headers"] = {"Host": node["ws_host"]}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": node.get("service") or node.get("path") or ""}
    elif net in ("h2", "http"):
        stream["network"] = "h2"
        hs = {"path": node.get("path") or "/"}
        if node.get("ws_host"):
            hs["host"] = [node["ws_host"]]
        stream["httpSettings"] = hs
    elif net == "tcp" and node.get("type") == "http":
        stream["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [node.get("path") or "/"]}}}

    if sec == "tls":
        ts = {"allowInsecure": False}
        if node.get("sni"):
            ts["serverName"] = node["sni"]
        if node.get("fp"):
            ts["fingerprint"] = node["fp"]
        if node.get("alpn"):
            ts["alpn"] = [a.strip() for a in node["alpn"].split(",") if a.strip()]
        stream["security"] = "tls"
        stream["tlsSettings"] = ts
    elif sec == "reality":
        rs = {"fingerprint": node.get("fp") or "chrome",
              "publicKey": node.get("pbk", ""),
              "shortId": node.get("sid", "") or "",
              "serverName": node.get("sni") or host}
        if node.get("spx"):
            rs["spiderX"] = node["spx"]
        stream["security"] = "reality"
        stream["realitySettings"] = rs
    ob["streamSettings"] = stream

    return {
        "log": {"loglevel": "warning",
                "error": str(CORE_DIR / "内核错误.log")},
        "inbounds": [
            {"tag": "http-in", "listen": "127.0.0.1", "port": int(http_port),
             "protocol": "http", "settings": {}},
            {"tag": "socks-in", "listen": "127.0.0.1", "port": int(socks_port),
             "protocol": "socks", "settings": {"udp": False}},
        ],
        "outbounds": [ob, {"tag": "direct", "protocol": "freedom"}],
    }


def find_core_exe():
    """找内核：核心/xray.exe → 程序目录/xray.exe → 路径里的 xray → 本机 v2rayN 目录"""
    global _CORE_EXE
    if _CORE_EXE and Path(_CORE_EXE).exists():
        return Path(_CORE_EXE)
    saved = core_cfg().get("exe") or ""
    if saved and Path(saved).exists():
        _CORE_EXE = saved
        return Path(saved)
    for p in (CORE_DIR / "xray.exe", BASE / "xray.exe"):
        if p.exists():
            _CORE_EXE = str(p)
            return p
    w = shutil.which("xray") or shutil.which("xray.exe")
    if w:
        _CORE_EXE = w
        return Path(w)
    # 本机已有 v2rayN 安装目录（只扫常见位置的 3 层，避免满盘搜索卡界面）
    roots = [Path.home() / "Desktop", Path.home() / "Downloads",
             Path("D:/Tools"), Path("C:/Program Files"), Path("C:/Program Files (x86)")]
    seen = []
    for r in roots:
        if not r.exists():
            continue
        seen.append(r)
        try:
            seen += [p for p in r.iterdir() if p.is_dir()]
        except Exception:
            pass
    deep = []
    for r in list(seen):
        try:
            deep += [p for p in r.iterdir() if p.is_dir()]
        except Exception:
            continue
    for r in seen + deep:
        for pat in ("*/bin/Xray/xray.exe", "*/*/bin/Xray/xray.exe"):
            try:
                for cand in r.glob(pat):
                    _CORE_EXE = str(cand)
                    return cand
            except Exception:
                continue
    return None


def core_running():
    p = _CORE_PROC
    return bool(p and p.poll() is None)


def _core_matches(node):
    """比较完整的节点出口配置，避免同 host/port 但凭据或传输参数不同被误判为同一节点。"""
    if not core_running():
        return False
    try:
        current = json.loads((CORE_DIR / "config.json").read_text(encoding="utf-8"))
        inbounds = current.get("inbounds") or []
        ports = {x.get("tag"): int(x.get("port") or 0) for x in inbounds}
        http_port = ports.get("http-in")
        socks_port = ports.get("socks-in")
        if not http_port or not socks_port:
            return False
        expected = build_xray_config(node or {}, http_port, socks_port)
        current_out = (current.get("outbounds") or [{}])[0]
        expected_out = (expected.get("outbounds") or [{}])[0]
        return current_out == expected_out
    except Exception:
        return False


def _read_tail(path, n=6):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = [x.strip() for x in f.readlines() if x.strip()]
        return "\n".join(lines[-n:])
    except Exception:
        return ""


def stop_core():
    """停止内核进程"""
    global _CORE_PROC
    p = _CORE_PROC
    _CORE_PROC = None
    if p:
        try:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except Exception:
                    p.kill()
        except Exception:
            pass
    try:
        (CORE_DIR / "core.pid").unlink()
    except Exception:
        pass
    # 清理临时副本
    tmp = globals().get("_TEMP_CORE")
    if tmp:
        try:
            Path(tmp).unlink()
        except Exception:
            pass
        globals()["_TEMP_CORE"] = None


def _spawn_core(exe, cfg_path, handle):
    """启动内核。不同系统/环境下限制不同，依次试几种方式，返回进程对象或 None"""
    BREAKAWAY = 0x01000000  # CREATE_BREAKAWAY_FROM_JOB
    cmdline = '"%s" -c "%s"' % (exe, cfg_path)
    tries = [
        ("常规", [str(exe), "-c", str(cfg_path)], dict(creationflags=CREATE_NO_WINDOW)),
        ("脱离作业", [str(exe), "-c", str(cfg_path)],
         dict(creationflags=CREATE_NO_WINDOW | BREAKAWAY)),
        ("经命令行", cmdline, dict(shell=True, creationflags=CREATE_NO_WINDOW)),
    ]
    last = "未知原因"
    for name, cmd, kw in tries:
        try:
            p = subprocess.Popen(cmd, cwd=str(BASE), stdin=subprocess.DEVNULL,
                                 stdout=handle, stderr=handle, **kw)
        except Exception as e:
            last = "%s：%s" % (name, e)
            log("内核用「%s」方式启动报错：%s" % (name, e), "警告")
            continue
        for _ in range(8):
            time.sleep(0.15)
            if p.poll() is not None:
                break
        if p.poll() is None:
            log("内核已启动（方式：%s）" % name, "信息")
            return p
        last = "%s 退出码 %s" % (name, p.poll())
        log("内核用「%s」方式没起来（退出码 %s）" % (name, p.poll()), "警告")
        try:
            p.kill()
        except Exception:
            pass
    CORE_ERR_HINT.append(last)
    return None


def start_core(node=None, save=True):
    """启动内置内核。成功返回 True，失败原因写 CORE_ERR"""
    global _CORE_PROC, CORE_ERR
    with _CORE_LOCK:
        cfg = core_cfg()
        node = node or cfg.get("node") or {}
        if not node or not node.get("host"):
            CORE_ERR = "还没有填写节点，先粘贴一个链接"
            return False
        if _core_matches(node):
            return True
        exe = find_core_exe()
        if not exe:
            CORE_ERR = "没有找到内核文件 xray.exe（应放在 核心\\ 文件夹里）"
            return False

        stop_core()
        reap_stale_core()
        # 残留清干净后把端口收回默认值：否则一次端口冲突会让它永远漂在 20810
        if int(cfg.get("http_port") or 0) != CORE_HTTP_PORT and _port_free(CORE_HTTP_PORT):
            cfg["http_port"] = CORE_HTTP_PORT
        if int(cfg.get("socks_port") or 0) != CORE_SOCKS_PORT and _port_free(CORE_SOCKS_PORT):
            cfg["socks_port"] = CORE_SOCKS_PORT
        http_port = int(cfg.get("http_port") or CORE_HTTP_PORT)
        socks_port = int(cfg.get("socks_port") or CORE_SOCKS_PORT)
        # 端口被别的程序占着就自动换，否则新内核起不来却以为成功
        if not (_port_free(http_port) and _port_free(socks_port)):
            hp, sp = _pick_free_ports(http_port if http_port != socks_port else http_port)
            if not hp:
                CORE_ERR = "本地端口都被占用了，换不出可用端口"
                log(CORE_ERR, "错误")
                return False
            log("端口 %d/%d 被占用，自动改用 %d/%d" % (http_port, socks_port, hp, sp), "警告")
            http_port, socks_port = hp, sp
            cfg["http_port"], cfg["socks_port"] = hp, sp
            if save:
                save_rules_quiet()
        try:
            CORE_DIR.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
        cfg_path = CORE_DIR / "config.json"
        try:
            data = build_xray_config(node, http_port, socks_port)
            _write_json_atomic(cfg_path, data)
        except Exception as e:
            CORE_ERR = "节点配置生成失败：%s" % e
            log(CORE_ERR, "错误")
            return False

        try:
            for old in ("内核错误.log", "内核输出.log"):
                fp = CORE_DIR / old
                if fp.exists():
                    fp.unlink()
        except Exception:
            pass

        # 启动内核（内部会自动尝试几种方式，兼容不同系统限制）
        launched = False
        for attempt in (1, 2, 3):
            try:
                out = open(str(CORE_DIR / "内核输出.log"), "ab")
                log("正在启动内核（第 %d 次）：%s" % (attempt, exe), "信息")
                CORE_ERR_HINT.clear()
                pc = _spawn_core(exe, cfg_path, out)
                if pc is not None:
                    _CORE_PROC = pc
                    try:
                        (CORE_DIR / "core.pid").write_text(str(pc.pid), encoding="utf-8")
                    except Exception:
                        pass
                    launched = True
                    break
            except Exception as e:
                CORE_ERR = "内核启动失败：%s" % e
                log(CORE_ERR, "错误")
                return False
            log("第 %d 次启动没成功%s，2 秒后重试"
                % (attempt, ("（%s）" % CORE_ERR_HINT[-1]) if CORE_ERR_HINT else ""), "警告")
            stop_core()
            time.sleep(2.0)

        # 最后一招：把内核复制到别处再运行，绕开原文件被占用或锁定的情况
        if not launched:
            try:
                tmp_exe = Path(os.environ.get("TEMP") or str(CORE_DIR)) / "sr_core_tmp.exe"
                shutil.copy2(str(exe), str(tmp_exe))
                log("改用临时副本再试一次：%s" % tmp_exe, "警告")
                out = open(str(CORE_DIR / "内核输出.log"), "ab")
                CORE_ERR_HINT.clear()
                pc = _spawn_core(tmp_exe, cfg_path, out)
                if pc is not None:
                    _CORE_PROC = pc
                    globals()["_TEMP_CORE"] = tmp_exe
                    launched = True
            except Exception as e:
                log("临时副本方式失败：%s" % e, "警告")

        if not launched:
            tail = (_read_tail(CORE_DIR / "内核错误.log", 5)
                    or _read_tail(CORE_DIR / "内核输出.log", 5))
            CORE_ERR = "内核反复启动失败"
            if CORE_ERR_HINT:
                CORE_ERR += "（%s）" % CORE_ERR_HINT[-1]
            if tail:
                CORE_ERR += "：" + tail.replace("\n", " / ")
            log(CORE_ERR, "错误")
            _diag_core(exe, cfg_path)
            stop_core()
            return False

        for _ in range(50):
            if _CORE_PROC.poll() is not None:
                break
            if _tcp_open("127.0.0.1", http_port, 0.3):
                cfg["enabled"] = True
                if save:
                    save_rules_quiet()
                log("多功能订阅已启用：%s（本地端口 %d）" % (node_summary(node), http_port), "自动")
                return True
            time.sleep(0.15)

        code = _CORE_PROC.poll()
        tail = _read_tail(CORE_DIR / "内核错误.log", 5) or _read_tail(CORE_DIR / "内核输出.log", 5)
        CORE_ERR = "内核起来了但没有监听端口"
        if code is not None:
            CORE_ERR += "（已退出，退出码 %s）" % code
        if tail:
            CORE_ERR += "：" + tail.replace("\n", " / ")
        log(CORE_ERR, "错误")
        _diag_core(exe, cfg_path)
        stop_core()
        return False


def _diag_core(exe, cfg_path):
    """内核起不来时，把能查的都记下来，方便定位"""
    info = []
    # 1) 同一进程里执行系统命令，确认是不是"所有子进程都起不来"
    try:
        r = subprocess.run(["cmd", "/c", "echo ok"], capture_output=True, text=True,
                           timeout=6, creationflags=CREATE_NO_WINDOW)
        info.append("cmd 返回码 %s 输出 %r" % (r.returncode, (r.stdout or "")[:20]))
    except Exception as e:
        info.append("cmd 异常：%s" % e)
    # 2) 原位置执行
    try:
        r = subprocess.run([str(exe), "-version"], capture_output=True, text=True,
                           encoding="utf-8", errors="ignore", timeout=10,
                           stdin=subprocess.DEVNULL)
        info.append("原位置返回码 %s 输出 %r" % (r.returncode, (r.stdout or "")[:40]))
    except Exception as e:
        info.append("原位置异常：%s" % e)
    # 3) 复制到临时目录再执行，排除文件被占用
    try:
        tmpdir = Path(os.environ.get("TEMP") or "C:/Windows/Temp")
        cand = tmpdir / "sr_core_test.exe"
        shutil.copy2(str(exe), str(cand))
        r = subprocess.run([str(cand), "-version"], capture_output=True, text=True,
                           encoding="utf-8", errors="ignore", timeout=10,
                           stdin=subprocess.DEVNULL)
        info.append("临时副本返回码 %s 输出 %r" % (r.returncode, (r.stdout or "")[:40]))
        try:
            cand.unlink()
        except Exception:
            pass
    except Exception as e:
        info.append("临时副本异常：%s" % e)
    try:
        info.append("工作目录 %s" % os.getcwd())
    except Exception:
        pass
    log("内核诊断：" + "；".join(info), "信息")


def _hidden_startup():
    """无控制台父进程里启动内核：给它一个隐藏的控制台环境，不弹黑框也不给无效句柄"""
    if not IS_WIN:
        return None
    try:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        return si
    except Exception:
        return None


def test_core(port=None, timeout=10):
    """通过多功能订阅拉一次真实网页，验证链路是不是真的能出去"""
    port = int(port or core_cfg().get("http_port") or CORE_HTTP_PORT)
    ms, err = _probe_node_proxy(port, timeout=min(float(timeout), 6.0))
    if ms is not None:
        log("节点测试通过：能正常打开网页", "自动")
        return True, "✓ 节点可用（真实连接 %d ms）" % ms
    if err == "内核未就绪":
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=2)
            s.close()
        except Exception as e:
            return False, "连不上本地内核端口 %d：%s" % (port, e)
        return False, "节点测试失败：内核没响应"
    return False, "节点测试失败：%s" % (err or "未知原因")


# ------------------------------------------------------------
# 订阅节点测速：真实连接延迟（起临时内核 → 经节点访问 generate_204）
# ------------------------------------------------------------
def _free_local_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        try:
            s.close()
        except Exception:
            pass


def _tcp_latency(host, port, timeout=2.0):
    """TCP 握手延迟（毫秒）；连不上返回 (None, 原因)"""
    host = str(host or "").strip()
    try:
        port = int(port or 0)
    except Exception:
        port = 0
    if not host or not port:
        return None, "节点信息不完整"
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        try:
            s.close()
        except Exception:
            pass
    except socket.timeout:
        return None, "服务器连接超时"
    except Exception:
        return None, "服务器连不上"
    return max(1, int((time.perf_counter() - t0) * 1000)), ""


def _probe_node_proxy(http_port, timeout=5.0):
    """经临时内核的 HTTP 入口访问 generate_204，返回真实延迟（毫秒）和失败原因"""
    try:
        s = socket.create_connection(("127.0.0.1", int(http_port)), timeout=2.0)
    except Exception:
        return None, "内核未就绪"
    try:
        s.settimeout(timeout)
        host = "www.gstatic.com"
        req = ("GET http://%s/generate_204 HTTP/1.1\r\n"
               "Host: %s\r\nUser-Agent: SmartRoute\r\nConnection: close\r\n\r\n"
               % (host, host)).encode("ascii")
        t0 = time.perf_counter()
        s.sendall(req)
        buf = b""
        while b"\r\n" not in buf and len(buf) < 512:
            chunk = s.recv(256)
            if not chunk:
                break
            buf += chunk
        ms = max(1, int((time.perf_counter() - t0) * 1000))
        first = buf.split(b"\r\n", 1)[0].decode("latin-1", "ignore")
        parts = first.split()
        code = parts[1] if len(parts) > 1 else ""
        if code == "204" or code.startswith("2"):
            return ms, ""
        return None, "不可用（%s）" % (code or "无响应")
    except socket.timeout:
        return None, "测试超时"
    except Exception:
        return None, "测试失败"
    finally:
        try:
            s.close()
        except Exception:
            pass


def _test_node_real(node, exe, timeout=5.0):
    """用临时内核对一个节点做真连接测速，返回 (ok, 毫秒, 失败原因)"""
    host = str((node or {}).get("host") or "").strip()
    try:
        port = int((node or {}).get("port") or 0)
    except Exception:
        port = 0
    if not host or not port:
        return False, None, "节点信息不完整"
    # 先做短超时 TCP 预检，明显连不上的不用起内核
    if _tcp_latency(host, port, timeout=1.8)[0] is None:
        return False, None, "服务器连不上"
    td = None
    proc = None
    out = None
    try:
        td = tempfile.mkdtemp(prefix="sr_lat_")
        hp = _free_local_port()
        sp = _free_local_port()
        for _ in range(8):
            if sp != hp:
                break
            sp = _free_local_port()
        cfg = build_xray_config(node, hp, sp)
        cfg["log"] = {"loglevel": "warning"}
        cfg_path = os.path.join(td, "config.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        out = open(os.path.join(td, "out.log"), "wb")
        proc = subprocess.Popen([str(exe), "-c", cfg_path], cwd=td,
                                stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                                creationflags=CREATE_NO_WINDOW)
        deadline = time.time() + 2.5
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            if _tcp_open("127.0.0.1", hp, 0.2):
                ready = True
                break
            time.sleep(0.06)
        if not ready:
            return False, None, "内核启动失败"
        ms, perr = _probe_node_proxy(hp, timeout=timeout)
        if ms is None:
            return False, None, perr or "测试失败"
        return True, ms, ""
    except Exception:
        return False, None, "测试失败"
    finally:
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=1.5)
                    except Exception:
                        proc.kill()
            except Exception:
                pass
        if out is not None:
            try:
                out.close()
            except Exception:
                pass
        if td:
            shutil.rmtree(td, ignore_errors=True)


def test_nodes_real_latency(nodes, timeout=5.0, workers=4, on_result=None):
    """并发测试多个订阅节点的真连接延迟。on_result(i, ok, ms, msg, kind)
    kind: real（真连接） / tcp（没找到内核时的降级 TCP 延迟）"""
    nodes = list(nodes or [])
    n = len(nodes)
    results = [None] * n
    if not n:
        return results
    exe = find_core_exe()
    lock = threading.Lock()
    jobs = list(range(n))

    def worker():
        while True:
            with lock:
                if not jobs:
                    return
                i = jobs.pop(0)
            node = nodes[i]
            try:
                if exe:
                    ok, ms, msg = _test_node_real(node, exe, timeout=timeout)
                    kind = "real"
                else:
                    ms, err = _tcp_latency(node.get("host"), node.get("port"),
                                           timeout=min(2.5, max(1.0, timeout)))
                    ok, msg, kind = (ms is not None), err, "tcp"
            except Exception:
                ok, ms, msg, kind = False, None, "测试失败", ("real" if exe else "tcp")
            results[i] = (ok, ms, msg, kind)
            if on_result:
                try:
                    on_result(i, ok, ms, msg, kind)
                except Exception:
                    pass

    ths = [threading.Thread(target=worker, daemon=True)
           for _ in range(min(max(1, int(workers)), n))]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    return results


RULES_SAVE_LOCK = threading.RLock()


def _write_json_atomic(path, data):
    """原子写入 JSON 文件，避免程序中断留下半截配置。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with RULES_SAVE_LOCK:
        payload = json.dumps(data, ensure_ascii=False, indent=2)
        fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".",
                                        suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, str(path))
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


def _same_proxy_value(a, b):
    sa, sb = str(a or "").strip().lower(), str(b or "").strip().lower()
    return bool(sa) and sa == sb


def _points_to_own_proxy(values, own_server=None, own_pac=None):
    """values 里的代理设置是否就是 SmartRoute 接管后写入的值（own_* 可为单个值或一组值）。"""
    if not isinstance(values, dict):
        return False

    def _hit(cur, own):
        if own is None:
            return False
        owns = own if isinstance(own, (tuple, list, set)) else (own,)
        return any(_same_proxy_value(cur, x) for x in owns)

    return _hit(values.get("ProxyServer"), own_server) or _hit(values.get("AutoConfigURL"), own_pac)


def _proxy_origin_values(current, port=None):
    """把「接管前」读到的注册表值整理成可安全回滚的原始快照。

    如果读到的值已经指向本程序自己的 HTTP 代理 / PAC（典型场景：旧版本实例仍在托盘运行，
    新版本启动时读到的是旧实例写入的值），绝不能把它当成“用户原始设置”保存——
    否则退出时会把系统代理恢复到一个已关闭的本机端口，导致整机断网；这里按“原本未设代理”处理。
    用户自己的其它代理设置（非本程序地址）原样保留。
    """
    cur = {k: (current or {}).get(k) for k in
           ("AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride")}
    try:
        p = int(port if port is not None else (globals().get("PROXY_PORT") or DEFAULT_HTTP_PORT))
    except Exception:
        p = DEFAULT_HTTP_PORT
    try:
        pac_port = int(globals().get("PAC_PORT") or DEFAULT_PAC_PORT)
    except Exception:
        pac_port = DEFAULT_PAC_PORT
    own_srv = ("127.0.0.1:%d" % p, "localhost:%d" % p)
    own_pac = ("http://127.0.0.1:%d/proxy.pac" % pac_port,
               "http://localhost:%d/proxy.pac" % pac_port)
    if _points_to_own_proxy(cur, own_srv, own_pac):
        return {"AutoConfigURL": None, "ProxyEnable": 0, "ProxyServer": None,
                "ProxyOverride": cur.get("ProxyOverride")}
    return cur


def _load_proxy_snapshot():
    """读取上次接管前的代理快照；损坏或未知格式不作为恢复依据。"""
    try:
        with open(PROXY_BACKUP_PATH, "r", encoding="utf-8") as f:
            payload = json.load(f)
        values = payload.get("values") if isinstance(payload, dict) and payload.get("version") == 1 else None
        if not isinstance(values, dict):
            return None
        if any(k not in ("AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride")
               for k in values):
            return None
        if any(v is not None and not isinstance(v, (str, int)) for v in values.values()):
            return None
        result = {k: values.get(k) for k in
                  ("AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride")}
        managed = payload.get("managed") if isinstance(payload, dict) else None
        if isinstance(managed, dict) and all(
                isinstance(managed.get(k), (str, int))
                for k in ("AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride")):
            result["__managed__"] = dict(managed)
            # 纠正旧版本误存的「接管状态当原始值」快照，避免退出时把 8899/PAC 写回注册表
            if _points_to_own_proxy(result, managed.get("ProxyServer"), managed.get("AutoConfigURL")):
                result.update({"AutoConfigURL": None, "ProxyEnable": 0, "ProxyServer": None})
        return result
    except FileNotFoundError:
        return None
    except Exception as e:
        log("原系统代理快照读取失败：%s" % e, "警告")
        return None


def _save_proxy_snapshot(values, url, static_proxy, bypass):
    """原子保存原值及本次接管标记；失败时阻止系统代理接管。"""
    payload = {
        "version": 1,
        "values": {k: values.get(k) for k in
                   ("AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride")},
        "managed": {"AutoConfigURL": url, "ProxyEnable": 1,
                    "ProxyServer": static_proxy, "ProxyOverride": bypass},
    }
    _write_json_atomic(PROXY_BACKUP_PATH, payload)


def _clear_proxy_snapshot():
    try:
        PROXY_BACKUP_PATH.unlink()
        return True
    except FileNotFoundError:
        return True
    except OSError as e:
        log("原系统代理快照清理失败：%s" % e, "警告")
        return False


def _proxy_restore_plan(snapshot, current, port=8899,
                        pac_url="http://127.0.0.1:8765/proxy.pac", bypass=""):
    """只返回当前值仍与 SmartRoute 接管值一致的注册表项，保护用户后续修改。"""
    expected = snapshot.get("__managed__") or {
        "AutoConfigURL": pac_url,
        "ProxyEnable": 1,
        "ProxyServer": "127.0.0.1:%d" % int(port),
        "ProxyOverride": bypass,
    }
    owned = (current.get("AutoConfigURL") == expected["AutoConfigURL"]
             or current.get("ProxyServer") == expected["ProxyServer"])
    if not owned:
        return {}
    return {name: snapshot.get(name) for name, value in expected.items()
            if current.get(name) == value}


def _write_rules_atomic():
    """在进程内串行化规则保存，并通过同目录原子替换避免半截 JSON。"""
    _write_json_atomic(RULES_PATH, RULES)


def save_rules_quiet():
    """保存规则（静默，失败只写日志）"""
    try:
        _write_rules_atomic()
    except Exception as e:
        log("规则保存失败：%s" % e, "警告")


def core_status_text():
    c = core_cfg()
    if not c.get("enabled"):
        return L("多功能订阅未启用")
    if core_running():
        return L("多功能订阅运行中（%s）") % node_summary(c.get("node") or {})
    return L("多功能订阅已开启但内核没在跑")


# ============================================================
# 开机自启（写 HKCU Run，不需要管理员权限）
# ============================================================
AUTOSTART_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_NAME = "SmartRoute"


def _autostart_cmd():
    """写进注册表后 Windows 登录时以托盘模式启动，不打扰桌面。"""
    if getattr(sys, "frozen", False):
        return '"%s" --tray' % sys.executable
    return '"%s" "%s" --tray' % (sys.executable, str(Path(__file__).resolve()))


def autostart_enabled():
    if not IS_WIN:
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY) as k:
            v, _t = winreg.QueryValueEx(k, AUTOSTART_NAME)
            return bool(v)
    except Exception:
        return False


def set_autostart(on):
    """返回 (是否成功, 说明)"""
    if not IS_WIN:
        return False, "仅支持 Windows"
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY, 0,
                            winreg.KEY_SET_VALUE) as k:
            if on:
                winreg.SetValueEx(k, AUTOSTART_NAME, 0, winreg.REG_SZ, _autostart_cmd())
            else:
                try:
                    winreg.DeleteValue(k, AUTOSTART_NAME)
                except FileNotFoundError:
                    pass
        return True, ("已开启开机自启" if on else "已关闭开机自启")
    except Exception as e:
        return False, "设置开机自启失败：%s" % e


def factory_reset():
    """恢复出厂设置：配置回内置默认，日志 / 备份 / 内核运行文件清空。

    只动程序自己目录里的数据，程序本体（exe / 核心里的 xray 与图标 / README / 源码包）一概不碰；
    系统代理保持接管，网络不断。返回 (是否成功, 给界面的说明)。
    """
    root_dir = BASE.resolve()

    def _inside(p):
        """只允许删/改 BASE 下面的东西，防止路径拼错把别处删了"""
        try:
            rp = p.resolve()
        except Exception:
            return False
        return rp != root_dir and root_dir in rp.parents

    try:
        stop_core()
    except Exception:
        pass

    # 这条只为了让界面日志页显示结果：日志目录随后会被整个删掉，磁盘上不留痕
    log("恢复出厂设置：配置、日志、备份已清空，节点需要重新解析启用", "警告")

    # 1) 配置回出厂：优先用 exe 里打包的那份（单文件跑也能恢复）
    try:
        src = BUNDLED / "rules.json"
        if src.exists() and src.resolve() != RULES_PATH.resolve():
            shutil.copy2(str(src), str(RULES_PATH))
        else:
            # 源码运行时 BUNDLED 与 BASE 相同，不能把当前已修改的 rules.json
            # 当作出厂模板；使用内置最小默认配置真正恢复初始状态。
            defaults = {"default": "auto", "process_rules": {}, "domain_rules": [],
                        "upstream": {"mode": "auto"}}
            _write_json_atomic(RULES_PATH, defaults)
    except Exception as e:
        log("恢复出厂失败（写配置）：%s" % e, "错误")
        return False, "恢复失败：%s" % e

    # 2) 状态文件（上游记忆）
    try:
        if STATE_PATH.exists() and _inside(STATE_PATH):
            STATE_PATH.unlink()
    except Exception:
        pass

    # 3) 核心/ 只清内容、保留目录（那是内核运行区，不能整个删）
    for name in ("config.json", "core.pid", "内核输出.log", "内核错误.log"):
        p = CORE_DIR / name
        try:
            if p.exists() and _inside(p):
                p.unlink()
        except Exception:
            pass

    # 4) 日志 / 备份 整个清空（先把异步写盘队列排空，免得写完又被重建）
    try:
        flush_log_disk(0.8)
    except Exception:
        pass
    for folder in (LOG_DIR, BACKUP_DIR):
        try:
            if _inside(folder) and folder.exists():
                shutil.rmtree(str(folder), ignore_errors=True)
        except Exception:
            pass

    # 5) 内存也换回出厂配置：不重启程序就生效
    try:
        with open(RULES_PATH, "r", encoding="utf-8") as f:
            fresh = json.load(f)
    except Exception as e:
        return False, "恢复失败（读配置）：%s" % e
    RULES.clear()
    RULES.update(fresh)
    try:
        STATE.clear()          # 只清内存，不再写盘，保证目录里不留 state 文件
    except Exception:
        pass
    eng = globals().get("RULES_ENGINE")
    if eng is not None:
        try:
            eng.reload(RULES)
        except Exception:
            pass

    return True, "已恢复出厂设置（配置、日志、备份已清空）"


# ============================================================
# 在线更新（只检查、提示，是否升级由用户决定，不自动安装）
# ============================================================
def _ver_tuple(v):
    """'2.2' / 'v2.10.1' → (2, 10, 1) 便于比较"""
    out = []
    for part in str(v or "").strip().lstrip("vV").split("."):
        part = part.strip()
        digits = ""
        for ch in part:
            if ch.isdigit():
                digits += ch
            else:
                break
        out.append(int(digits or 0))
    while len(out) < 3:
        out.append(0)
    return tuple(out)


def _require_https_url(url, label="更新地址"):
    parsed = urlparse(str(url or "").strip())
    if (parsed.scheme.lower() != "https" or not parsed.hostname
            or parsed.username or parsed.password):
        raise ValueError("%s必须是无账号密码的 HTTPS URL" % label)
    return parsed


def parse_manifest(text):
    """解析并校验更新清单；下载地址必须 HTTPS，SHA256 若提供必须为完整 64 位。"""
    try:
        d = json.loads(text)
    except Exception as e:
        raise ValueError(L("更新清单不是合法 JSON：%s") % e)
    if not isinstance(d, dict) or not str(d.get("version") or "").strip():
        raise ValueError(L("更新清单格式不对：缺少 version 字段"))
    url = str(d.get("url") or "").strip()
    page = str(d.get("page") or url).strip()
    sha256 = str(d.get("sha256") or "").strip().lower()
    if url:
        _require_https_url(url, "更新包下载地址")
    if page:
        _require_https_url(page, "更新发布页")
    if sha256 and (len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256)):
        raise ValueError("更新清单 SHA256 必须是 64 位十六进制字符串")
    return {
        "version": str(d.get("version")).strip(),
        "url": url,
        "page": page,
        "sha256": sha256,
        "notes": str(d.get("notes") or "").strip(),
    }


def check_update(manifest_url=None, fetcher=None):
    """检查更新。返回 (has_new, manifest, err)。只比较版本，绝不自动安装"""
    url = (manifest_url if manifest_url is not None
           else str(update_cfg().get("manifest") or "")).strip()
    if not url:
        return False, None, L("还没配置更新清单地址（填一个 JSON 清单的网址，例如 GitHub 上的 raw 链接）")
    try:
        _require_https_url(url, "更新清单地址")
    except Exception as e:
        return False, None, str(e)
    try:
        text = fetcher(url) if fetcher else fetch_subscription(url, timeout=12)
    except Exception as e:
        return False, None, L("拉取更新清单失败：%s") % e
    try:
        m = parse_manifest(text)
    except Exception as e:
        return False, None, str(e)
    return _ver_tuple(m["version"]) > _ver_tuple(APP_VERSION), m, ""


# ============================================================
# 下载加速：智能选路（国内直连 / 海外走分流引擎）+ 多连接分段并发
# ============================================================
def _dl_opener(route):
    """route='direct' 直连；route='proxy' 走本机分流引擎（引擎再按规则走节点或上游）"""
    if route == "proxy":
        px = "http://127.0.0.1:%d" % int(globals().get("PROXY_PORT") or 8899)
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": px, "https": px}))
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _route_for_url(url, host=None):
    """智能选路：按分流规则判断该直连还是走代理（国内直连快，海外走代理通）"""
    try:
        host = host or (urlparse(url).hostname or "")
        if not host or host in ("127.0.0.1", "localhost", "::1"):
            return "direct"
        if RULES_ENGINE is not None:
            action, _why = RULES_ENGINE.decide("SmartRoute.exe", host)
            if action == "proxy":
                return "proxy"
        return "direct"
    except Exception:
        return "direct"


def _dl_probe(url, route, timeout=8):
    """探测：能否分段、总大小多少。返回 (ok, total, ranges_ok, err)"""
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "SmartRoute/%s" % APP_VERSION, "Range": "bytes=0-0"})
        with _dl_opener(route).open(req, timeout=timeout) as r:
            _require_https_url(r.geturl(), "更新包重定向地址")
            r.read(64)
            cr = r.headers.get("Content-Range") or ""
            status = int(getattr(r, "status", 200))
            total = None
            if "/" in cr:
                try:
                    total = int(cr.rsplit("/", 1)[1])
                except ValueError:
                    total = None
            if total is None:
                cl = r.headers.get("Content-Length")
                try:
                    total = int(cl) if (cl and status == 200) else None
                except ValueError:
                    total = None
            return True, total, (status == 206 and bool(total)), ""
    except Exception as e:
        return False, None, False, str(e)


def _dl_range(url, route, start, end, timeout=30):
    """取 [start, end] 字节段，返回 bytes"""
    req = urllib.request.Request(url, headers={
        "User-Agent": "SmartRoute/%s" % APP_VERSION,
        "Range": "bytes=%d-%d" % (start, end)})
    with _dl_opener(route).open(req, timeout=timeout) as r:
        _require_https_url(r.geturl(), "更新包重定向地址")
        return r.read()


def _open_in_explorer(path):
    """在资源管理器里选中文件（非 Windows 退回打开所在目录）"""
    try:
        if IS_WIN:
            subprocess.Popen(["explorer", "/select,", str(path)])
        else:
            import webbrowser
            webbrowser.open(str(Path(path).parent))
    except Exception:
        pass


def smart_download(url, dest_path, progress=None, parts=4):
    """智能加速下载（更新包用）：
      - 选路：按分流规则决定先直连还是先走本机引擎；一条不通自动换另一条
      - 加速：服务器支持 Range 且文件 ≥512KB 时，多连接分段并发下载（最多 4 段）
      - 先写 .part，完整后才改名；失败不破坏已有文件
    progress(done, total, route, nparts) 在后台线程里回调。
    返回 {ok, path, bytes, seconds, speed, route, parts, err}"""
    _require_https_url(url, "更新包下载地址")
    dest = Path(dest_path)
    tmp = dest.with_name(dest.name + ".part")
    t0 = time.time()
    first = _route_for_url(url)
    routes = [first, "direct" if first == "proxy" else "proxy"]
    err = ""
    for route in routes:
        ok, total, ranges_ok, perr = _dl_probe(url, route)
        if not ok:
            err = perr
            continue
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            done = [0]
            lock = threading.Lock()
            nparts = 1
            if ranges_ok and total and total >= 512 * 1024 and parts > 1:
                nparts = min(parts, max(1, total // (256 * 1024)), 8)

            def report():
                if progress:
                    try:
                        progress(done[0], total, route, nparts)
                    except Exception:
                        pass

            if nparts == 1:
                req = urllib.request.Request(url, headers={"User-Agent": "SmartRoute/%s" % APP_VERSION})
                with _dl_opener(route).open(req, timeout=25) as r, open(tmp, "wb") as f:
                    _require_https_url(r.geturl(), "更新包重定向地址")
                    while True:
                        chunk = r.read(65536)
                        if not chunk:
                            break
                        f.write(chunk)
                        done[0] += len(chunk)
                        report()
            else:
                seg = total // nparts
                ranges = []
                for i in range(nparts):
                    st = i * seg
                    en = total - 1 if i == nparts - 1 else (i + 1) * seg - 1
                    ranges.append((st, en))
                with open(tmp, "wb") as f:
                    f.truncate(total)
                errs = []

                def worker(st, en):
                    try:
                        data = _dl_range(url, route, st, en)
                        if len(data) != (en - st + 1):
                            raise RuntimeError("segment size mismatch")
                        with lock:
                            with open(tmp, "r+b") as f:
                                f.seek(st)
                                f.write(data)
                            done[0] += len(data)
                        report()
                    except Exception as ex:
                        errs.append(ex)
                ths = [threading.Thread(target=worker, args=rg, daemon=True) for rg in ranges]
                for t in ths:
                    t.start()
                for t in ths:
                    t.join()
                if errs:
                    raise RuntimeError("分段下载失败：%s" % errs[0])
            if tmp.stat().st_size <= 0:
                raise RuntimeError("下载到 0 字节")
            tmp.replace(dest)
            secs = max(0.001, time.time() - t0)
            size = dest.stat().st_size
            return {"ok": True, "path": str(dest), "bytes": size, "seconds": secs,
                    "speed": size / secs, "route": route, "parts": nparts, "err": ""}
        except Exception as e:
            err = str(e)
            try:
                if tmp.exists():
                    tmp.unlink()
            except Exception:
                pass
    return {"ok": False, "path": "", "bytes": 0, "seconds": time.time() - t0,
            "speed": 0, "route": "", "parts": 0, "err": err or "download failed"}


# ============================================================
# 配置导出 / 导入
# ============================================================
def export_config(path):
    """把当前全部配置导出到文件（含订阅地址 / 节点等，别随便外传）"""
    data = {
        "_app": "SmartRoute",
        "_version": APP_VERSION,
        "_exported": time.strftime("%Y-%m-%d %H:%M:%S"),
        "_note": "此文件含订阅地址、节点等敏感信息，请勿外传",
        "rules": RULES,
    }
    p = Path(path)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


def validate_import_config(data):
    """校验导入内容并返回 rules 字典（深拷贝）；格式不对抛 ValueError"""
    if not isinstance(data, dict):
        raise ValueError("文件内容不是 JSON 对象")
    rules = data.get("rules") if isinstance(data.get("rules"), dict) else data
    if not isinstance(rules, dict):
        raise ValueError("找不到配置内容")
    keys = ("process_rules", "domain_rules", "upstream", "core", "listen", "default")
    if not any(k in rules for k in keys):
        raise ValueError("这不像 SmartRoute 的配置（找不到规则 / 上游 / 节点等字段）")
    if "process_rules" in rules and not isinstance(rules["process_rules"], dict):
        raise ValueError("process_rules 格式不对")
    if "domain_rules" in rules and not isinstance(rules["domain_rules"], list):
        raise ValueError("domain_rules 格式不对")
    return json.loads(json.dumps(rules))


def load_config_file(path):
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
    except Exception as e:
        raise ValueError("读取失败：%s" % e)
    return validate_import_config(data)


# ============================================================
# 分流代理服务
# ============================================================
def _parse_host_port(target, default_port=80):
    target = target.strip()
    if "://" in target:
        parsed = urlparse(target)
        return parsed.hostname or "", parsed.port or (443 if parsed.scheme == "https" else default_port)
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if ":" in target:
        host, port = target.rsplit(":", 1)
        try:
            return host, int(port)
        except ValueError:
            return target, default_port
    return target, default_port


def _idna_bytes(host):
    """域名转字节。Python 3 的 idna codec 不接受 errors 参数，
    写 encode("idna","ignore") 会直接抛 UnicodeError —— 这里兜住。"""
    try:
        return host.encode("idna")
    except Exception:
        pass
    try:
        return host.encode("ascii", "ignore")
    except Exception:
        return host.encode("utf-8", "ignore")


def _upstream_auth(up):
    """上游代理的账号密码（配置在 upstream 段）。多功能订阅是本地端口，不需要认证"""
    try:
        c = core_cfg()
        if (str(up[0]) in ("127.0.0.1", "localhost")
                and int(up[1]) == int(c.get("http_port") or CORE_HTTP_PORT)):
            return "", ""
    except Exception:
        pass
    u = up_cfg()
    if u.get("mode") == "profile":
        for profile in upstream_profiles():
            if (profile["host"], profile["port"], profile["proto"]) == (
                    str(up[0]), int(up[1]), str(up[2]).lower()):
                return profile["auth_user"], profile["auth_pass"]
    return str(u.get("auth_user") or ""), str(u.get("auth_pass") or "")


def _socks_auth_packet(user, pw):
    """SOCKS5 用户名/密码子协商（RFC 1929）"""
    ub = str(user).encode("utf-8")[:255]
    pb = str(pw).encode("utf-8")[:255]
    return b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb


def _http_auth_line(user, pw):
    """HTTP 代理 Basic 认证头（不含结尾 CRLF）"""
    token = base64.b64encode(("%s:%s" % (user, pw)).encode("utf-8")).decode("ascii")
    return "Proxy-Authorization: Basic %s" % token


def _connect_upstream_socket(up, timeout=4):
    """连接上游代理端点；安全 DNS 模式要求使用 IP，避免启动隧道前泄漏系统 DNS。"""
    host = str(up[0] or "").strip()
    dcfg = RULES.get("dns") if isinstance(RULES, dict) else None
    if isinstance(dcfg, dict) and dcfg.get("safe"):
        if host.lower() == "localhost":
            host = "127.0.0.1"
        else:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                raise RuntimeError("安全 DNS 模式要求上游代理地址填写 IP，已阻断系统 DNS 查询")
    return socket.create_connection((host, int(up[1])), timeout=timeout)


def _connect_upstream(up, host, port, auth_override=None):
    """通过 SOCKS5 或 HTTP CONNECT 建立上游隧道；握手失败时始终关闭 socket。"""
    user, pw = auth_override if auth_override is not None else _upstream_auth(up)
    s = _connect_upstream_socket(up, timeout=4)
    try:
        s.settimeout(4)
        port = int(port)
        if not 1 <= port <= 65535:
            raise RuntimeError("目标端口无效")
        if up[2] == "socks":
            methods = b"\x00\x02" if user else b"\x00"
            s.sendall(b"\x05" + bytes([len(methods)]) + methods)
            head = _recv_exact(s, 2)
            if not head or head[0] != 5:
                raise RuntimeError("上游 SOCKS 握手失败")
            if head[1] == 2:
                if not user:
                    raise RuntimeError("上游 SOCKS 需要账号密码（去「上游代理」页填）")
                s.sendall(_socks_auth_packet(user, pw))
                ar = _recv_exact(s, 2)
                if not ar or ar[0] != 1 or ar[1] != 0:
                    raise RuntimeError("上游 SOCKS 账号或密码不对")
            elif head[1] != 0:
                raise RuntimeError("上游 SOCKS 不接受当前的认证方式")

            target = str(host or "").strip().strip("[]")
            try:
                addr = ipaddress.ip_address(target)
                atyp = 1 if addr.version == 4 else 4
                address = addr.packed
            except ValueError:
                address = _idna_bytes(target)
                if not address or len(address) > 255:
                    raise RuntimeError("目标域名无效或过长")
                atyp = 3
                address = bytes([len(address)]) + address
            s.sendall(b"\x05\x01\x00" + bytes([atyp]) + address + struct.pack(">H", port))
            resp = _recv_exact(s, 4)
            if not resp or resp[0] != 5 or resp[2] != 0:
                raise RuntimeError("上游 SOCKS 响应无效")
            if resp[1] != 0:
                raise RuntimeError("上游 SOCKS 连接失败（状态 %d）" % resp[1])
            if resp[3] == 1:
                bound_len = 4
            elif resp[3] == 4:
                bound_len = 16
            elif resp[3] == 3:
                ln = _recv_exact(s, 1)
                if not ln or ln[0] == 0:
                    raise RuntimeError("上游 SOCKS 响应不完整")
                bound_len = ln[0]
            else:
                raise RuntimeError("上游 SOCKS 返回未知地址类型")
            if _recv_exact(s, bound_len + 2) is None:
                raise RuntimeError("上游 SOCKS 响应不完整")
            return s

        target = "[%s]:%d" % (host, port) if ":" in str(host) else "%s:%d" % (host, port)
        req = "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n" % (target, target)
        if user:
            req += _http_auth_line(user, pw) + "\r\n"
        req += "\r\n"
        s.sendall(req.encode("ascii", "ignore"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = s.recv(1)
            if not chunk:
                break
            buf.extend(chunk)
        if b"\r\n\r\n" not in buf:
            raise RuntimeError("上游代理响应头不完整或超过 8192 字节")
        first = bytes(buf).split(b"\r\n", 1)[0]
        try:
            parts = first.decode("iso-8859-1").split(None, 2)
            status = int(parts[1]) if len(parts) >= 2 else 0
        except Exception:
            status = 0
        if status in (401, 407):
            raise RuntimeError("上游代理账号或密码不对" if user
                               else "上游代理需要账号密码（去「上游代理」页填）")
        if status != 200:
            raise RuntimeError("上游代理拒绝连接（HTTP %d）" % status)
        return s
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        raise


def _connect_direct(host, port, timeout=6):
    """建立直连。dns.safe 开启时，域名必须先经 DoH 解析，失败即阻断。"""
    target = str(host or "").strip().strip("[]")
    try:
        ipaddress.ip_address(target)
    except ValueError:
        dcfg = RULES.get("dns") if isinstance(RULES, dict) else None
        if isinstance(dcfg, dict) and dcfg.get("safe"):
            ip = RULES_ENGINE.resolve(target)
            if not ip:
                raise RuntimeError("安全 DNS 解析失败，已阻断直连")
            target = ip
    return socket.create_connection((target, int(port)), timeout=timeout)


PUMP_IDLE_TIMEOUT = 1800.0      # 长连接整体空闲上限：30 分钟（SSH / WebSocket / 长轮询）
PUMP_HALF_CLOSE_GRACE = 8.0     # 单向异常后留给另一方向排空在途数据的时间（5～10 秒）
PUMP_POLL = 0.5                 # 最长多久醒来检查一次空闲/宽限期


def _apply_keepalive(sock):
    """两端开启 TCP KeepAlive：长时间无数据也能发现死链，不靠缩短空闲超时。"""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except Exception:
        return
    if hasattr(socket, "SIO_KEEPALIVE_VALS"):
        try:
            # Windows: (开关, 空闲 120 秒开始探测, 探测间隔 30 秒)
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 120000, 30000))
            return
        except Exception:
            pass
    for opt, val in (("TCP_KEEPIDLE", 120), ("TCP_KEEPINTVL", 30), ("TCP_KEEPCNT", 6)):
        if hasattr(socket, opt):
            try:
                sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
            except Exception:
                pass


def _pump(a, b, count_conn=True):
    """双向转发 TCP 隧道，直到双方都 EOF / 整体空闲超时 / 异常。

    - 任一方向有数据都会刷新整体空闲计时；空闲上限 PUMP_IDLE_TIMEOUT（默认 30 分钟），
      不会像以前那样 300 秒就掐断空闲的 SSH / WebSocket / 长轮询。
    - 单向正常 EOF：只对另一方向 shutdown(SHUT_WR) 传 FIN，另一方向继续照常传输（半关闭），
      不因一端 EOF 立即关闭另一端，长单向传输（SSH 会话、WS 推送）不会被截断。
    - 单向异常/发送失败：另一方向获得 PUMP_HALF_CLOSE_GRACE 秒排空在途数据，随后关闭双端。
    - 无论正常结束、超时还是异常，finally 都会关闭两端 socket 并回收两个转发线程。
    """
    if count_conn:
        TRAFFIC["conn"] += 1
    _apply_keepalive(a)
    _apply_keepalive(b)
    for s in (a, b):
        try:
            s.settimeout(None)      # 用 select 等可读，避免共享超时导致 sendall 误超时
        except Exception:
            pass
    socks = (a, b)
    act = {"last": time.monotonic(), "deadline": None, "closed": False}
    act_lock = threading.Lock()

    def _force_close():
        with act_lock:
            if act["closed"]:
                return
            act["closed"] = True
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                s.close()
            except Exception:
                pass

    def _mark_error():
        with act_lock:
            if act["deadline"] is None:
                act["deadline"] = time.monotonic() + PUMP_HALF_CLOSE_GRACE

    def copy(src, dst, key):
        while True:
            now = time.monotonic()
            with act_lock:
                if act["closed"]:
                    return
                deadline = act["deadline"]
                last = act["last"]
            if deadline is not None:
                rem = deadline - now
            else:
                rem = last + PUMP_IDLE_TIMEOUT - now
            if rem <= 0:
                _force_close()
                return
            try:
                readable, _, _ = select.select([src], [], [], min(PUMP_POLL, rem))
            except Exception:
                _mark_error()
                return
            if not readable:
                continue
            try:
                data = src.recv(65536)
            except socket.timeout:
                continue
            except Exception:
                _mark_error()
                return
            if not data:
                # 正常 EOF：把 FIN 传给对端，另一方向继续工作（半关闭）
                try:
                    dst.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
                return
            with act_lock:
                act["last"] = time.monotonic()
            TRAFFIC[key] += len(data)
            try:
                dst.sendall(data)
            except Exception:
                _mark_error()
                return

    t1 = threading.Thread(target=copy, args=(a, b, "up"), daemon=True)
    t2 = threading.Thread(target=copy, args=(b, a, "down"), daemon=True)
    try:
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    finally:
        _force_close()
        if count_conn:
            TRAFFIC["conn"] -= 1


STATS = {"total": 0, "direct": 0, "proxy": 0, "start": time.time()}
# 实时流量（字节累计）+ 当前隧道连接数；界面每秒取差值换算成速率
TRAFFIC = {"conn": 0, "up": 0, "down": 0}


def _fmt_rate(bps):
    """字节/秒 → 人类可读"""
    if bps < 1024:
        return "%d B/s" % int(bps)
    if bps < 1024 * 1024:
        return "%.1f KB/s" % (bps / 1024.0)
    return "%.2f MB/s" % (bps / 1048576.0)


# ============================================================
# 内置 SOCKS5 入口
# Telegram / AyuGram / 部分游戏客户端只认 SOCKS5，完全不读系统代理，
# 注册表怎么设都管不到它们。这里给一个固定入口，转发逻辑与 HTTP
# 引擎共用同一套分流规则（进程规则 → 域名规则 → 国内 IP → 智能默认）。
# ============================================================
SOCKS_PORT = 1080
SOCKS_SERVER = None


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


class Socks5Server(_ListenPortMixin, socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 128


class Socks5Handler(socketserver.BaseRequestHandler):
    def _reply(self, code):
        try:
            self.request.sendall(b"\x05" + bytes([code]) + b"\x00\x01" + b"\x00" * 6)
        except Exception:
            pass

    def handle(self):
        cli = self.request
        tunnel = None
        try:
            cli.settimeout(20)
            head = _recv_exact(cli, 2)
            if not head or head[0] != 5:
                return
            if _recv_exact(cli, head[1]) is None:
                return
            cli.sendall(b"\x05\x00")  # 无需认证
            req = _recv_exact(cli, 4)
            if not req or req[1] != 1:  # 只接 CONNECT
                self._reply(7)
                return
            atyp = req[3]
            if atyp == 1:
                raw = _recv_exact(cli, 4)
                if raw is None:
                    return
                host = socket.inet_ntoa(raw)
            elif atyp == 3:
                ln = _recv_exact(cli, 1)
                if not ln:
                    return
                raw = _recv_exact(cli, ln[0])
                if raw is None:
                    return
                try:
                    host = raw.decode("idna")
                except Exception:
                    host = raw.decode("ascii", "ignore")
            elif atyp == 4:
                raw = _recv_exact(cli, 16)
                if raw is None:
                    return
                host = socket.inet_ntop(socket.AF_INET6, raw)
            else:
                self._reply(8)
                return
            pb = _recv_exact(cli, 2)
            if pb is None:
                return
            port = struct.unpack(">H", pb)[0]
            if _self_loop_blocked(host, port):
                log("已拦截 SOCKS5 转发到自身端口 %s:%d 的请求（防止代理递归回环）" % (host, port), "警告")
                self._reply(2)            # 0x02: connection not allowed by ruleset
                return

            try:
                pid = find_pid_for_client(self.client_address[1], SOCKS_PORT)
                proc = get_proc_name(pid)
            except Exception:
                proc = "未知进程"
            action, reason = RULES_ENGINE.decide(proc, host)
            STATS["total"] += 1
            STATS["direct" if action == "direct" else "proxy"] += 1
            log("SOCKS %s 访问 %s:%d → %s（%s）"
                % (proc, host, port, "直连" if action == "direct" else "代理", reason))

            strict = leak_blocked()
            if action == "proxy":
                up = get_upstream()
                if up:
                    try:
                        tunnel = _connect_upstream(up, host, port)
                    except Exception as e:
                        if strict:
                            log("多功能订阅连接失败（%s），已拦截，没有回退直连" % e, "错误")
                            self._reply(5)
                            return
                        log("上游连接失败（%s），自动改用直连" % e, "自动")
                        tunnel = None
                elif strict:
                    self._reply(5)
                    return
            if tunnel is None:
                tunnel = _connect_direct(host, port, timeout=8)
            self._reply(0)  # 成功
            cli.settimeout(None)
            _pump(cli, tunnel)
        except Exception as e:
            log("SOCKS 连接 %s:%s 失败：%s"
                % (self.client_address, getattr(self, "path", ""), e), "警告")
        finally:
            for s in (tunnel, cli):
                try:
                    if s is not None:
                        s.close()
                except Exception:
                    pass


def start_socks5():
    """给只认 SOCKS5 的程序一个固定入口，占用则顺延，端口写进日志"""
    global SOCKS_PORT, SOCKS_SERVER
    for port in (1080, 1081, 1082, 1083, 1088):
        try:
            srv = Socks5Server(("127.0.0.1", port), Socks5Handler)
        except Exception:
            continue
        SOCKS_PORT = port
        SOCKS_SERVER = srv
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        log("SOCKS5 入口已就绪：127.0.0.1:%d（Telegram / AyuGram / 游戏等填这个）"
            % port, "自动")
        return port
    log("SOCKS5 入口启动失败：1080~1088 端口都被占用", "警告")
    return 0


MAX_HTTP_BODY_BYTES = 64 * 1024 * 1024
MAX_HTTP_CHUNK_COUNT = 100000
MAX_HTTP_TRAILER_BYTES = 64 * 1024


def _header_values(headers, name):
    try:
        return list(headers.get_all(name, []))
    except Exception:
        value = headers.get(name)
        return [] if value is None else [value]


def _read_exact_stream(stream, length):
    """从 HTTP 请求流读取指定字节数；提前 EOF 视为请求体截断。"""
    chunks = []
    remaining = int(length)
    while remaining:
        part = stream.read(min(65536, remaining))
        if not part:
            raise ValueError("HTTP 请求体提前结束")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def _read_http_request_body(stream, headers):
    """严格校验 HTTP 请求体 framing，拒绝请求走私歧义并保留合法 framing。"""
    transfer_values = _header_values(headers, "Transfer-Encoding")
    length_values = _header_values(headers, "Content-Length")
    if transfer_values and length_values:
        raise ValueError("Transfer-Encoding 与 Content-Length 不得同时出现")
    if len(transfer_values) > 1 or len(length_values) > 1:
        raise ValueError("重复的 HTTP 消息长度头不被接受")
    transfer = str(transfer_values[0] if transfer_values else "").strip().lower()
    if transfer:
        codings = [x.strip() for x in transfer.split(",") if x.strip()]
        if codings != ["chunked"]:
            raise ValueError("不支持的 Transfer-Encoding")
        chunks, total, count, trailer_total = [], 0, 0, 0
        while True:
            line = stream.readline(8193)
            if not line or len(line) > 8192 or not line.endswith(b"\r\n"):
                raise ValueError("无效的 chunk size 行")
            chunks.append(line)
            size_text = line[:-2].split(b";", 1)[0].strip()
            if not size_text or any(c not in b"0123456789abcdefABCDEF" for c in size_text):
                raise ValueError("无效的 chunk size")
            size = int(size_text, 16)
            count += 1
            if count > MAX_HTTP_CHUNK_COUNT or total + size > MAX_HTTP_BODY_BYTES:
                raise ValueError("HTTP 请求体超过大小或分块数量限制")
            if size:
                data = _read_exact_stream(stream, size + 2)
                if not data.endswith(b"\r\n"):
                    raise ValueError("chunk 数据缺少 CRLF")
                total += size
                chunks.append(data)
                continue
            while True:
                trailer = stream.readline(8193)
                trailer_total += len(trailer or b"")
                if (not trailer or len(trailer) > 8192 or
                        trailer_total > MAX_HTTP_TRAILER_BYTES or
                        not trailer.endswith(b"\r\n")):
                    raise ValueError("无效的 chunk trailer")
                chunks.append(trailer)
                if trailer == b"\r\n":
                    return b"".join(chunks)
    length_text = str(length_values[0] if length_values else "0").strip()
    if not length_text or not length_text.isascii() or not length_text.isdigit():
        raise ValueError("无效的 Content-Length")
    length = int(length_text)
    if length > MAX_HTTP_BODY_BYTES:
        raise ValueError("HTTP 请求体超过 64 MiB 限制")
    return _read_exact_stream(stream, length) if length else b""


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SmartRoute/2.0"
    # CONNECT 切换为原始 TCP 隧道后不能丢掉 rfile 预读的 TLS 首包。
    # 禁用缓冲读取，避免请求头与 ClientHello 同包到达时被 makefile 预取。
    rbufsize = 0

    def log_message(self, *args):
        pass

    def _client_proc(self):
        try:
            pid = find_pid_for_client(self.client_address[1], PROXY_PORT)
            return get_proc_name(pid)
        except Exception:
            return "未知进程"

    def _deny(self, code, why):
        """拦下来直接告诉客户端，不偷偷直连"""
        self.close_connection = True
        try:
            body = ("SmartRoute 请求被拒绝：%s\n" % why).encode("utf-8")
            reason = {400: "Bad Request", 403: "Forbidden", 417: "Expectation Failed",
                      502: "Bad Gateway", 503: "Service Unavailable"}.get(code, "Proxy Error")
            head = ("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    "Content-Length: %d\r\nConnection: close\r\n\r\n"
                    % (code, reason, len(body)))
            self.connection.sendall(head.encode("latin-1", "ignore") + body)
        except Exception:
            pass

    def do_CONNECT(self):
        host, port = _parse_host_port(self.path, 443)
        if _self_loop_blocked(host, port):
            log("已拦截转发到自身端口 %s:%d 的请求（防止代理递归回环）" % (host, port), "警告")
            self._deny(403, "拒绝转发到本程序自己的监听端口")
            return
        proc = self._client_proc()
        action, reason = RULES_ENGINE.decide(proc, host)
        label = "直连" if action == "direct" else "代理"
        STATS["total"] += 1
        STATS["direct" if action == "direct" else "proxy"] += 1
        log("%s 访问 %s:%d → %s（%s）" % (proc, host, port, label, reason))
        tunnel = None
        strict = leak_blocked()
        try:
            if action == "proxy":
                up = get_upstream()
                if up:
                    try:
                        tunnel = _connect_upstream(up, host, port)
                    except Exception as e:
                        if strict:
                            log("多功能订阅连接失败（%s），已拦截，没有回退直连" % e, "错误")
                            self._deny(502, str(e))
                            return
                        log("上游连接失败（%s），自动改用直连" % e, "自动")
                        tunnel = None
                else:
                    if strict:
                        log("多功能订阅没就绪，已拦截，没有回退直连", "错误")
                        self._deny(503, "节点未就绪")
                        return
                    log("暂无可用上游，自动改用直连", "自动")
            if tunnel is None:
                tunnel = _connect_direct(host, port, timeout=6)
            self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            _pump(self.connection, tunnel)
        except Exception as e:
            log("连接 %s:%d 失败：%s" % (host, port, e), "警告")
        finally:
            try:
                tunnel.close()
            except Exception:
                pass
            try:
                self.connection.close()
            except Exception:
                pass
            self.close_connection = True

    def _plain_http(self):
        expect_values = _header_values(self.headers, "Expect")
        if expect_values:
            expectations = [x.strip().lower() for v in expect_values for x in str(v).split(",") if x.strip()]
            if expectations != ["100-continue"]:
                self._deny(417, "不支持的 Expect 请求头")
                self.close_connection = True
                return
            try:
                self.connection.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            except Exception:
                self.close_connection = True
                return
        try:
            body = _read_http_request_body(self.rfile, self.headers)
        except Exception as e:
            self._deny(400, str(e))
            self.close_connection = True
            return
        is_chunked = str(self.headers.get("Transfer-Encoding") or "").strip().lower() == "chunked"
        # 明文 ws://（以及其它 HTTP Upgrade 协议）：Upgrade / Connection 不能当普通逐跳头删掉，
        # 必须原样带给目标；收到 101 后切双向隧道，否则 WebSocket 握手会失败。
        upgrade_values = _header_values(self.headers, "Upgrade")
        upgrade_proto = ", ".join(str(v).strip() for v in upgrade_values if str(v).strip())
        is_upgrade = bool(upgrade_proto) and self.command == "GET"
        raw_url = self.path
        parsed = urlparse(raw_url)
        try:
            if parsed.hostname:
                host, port = parsed.hostname, parsed.port or 80
            else:
                host, port = _parse_host_port(self.headers.get("Host", ""), 80)
        except ValueError:
            self._deny(400, "目标地址或端口无效")
            return
        if _self_loop_blocked(host, port):
            log("已拦截转发到自身端口 %s:%d 的请求（防止代理递归回环）" % (host, port), "警告")
            self._deny(403, "拒绝转发到本程序自己的监听端口")
            return
        try:
            host_ip = ipaddress.ip_address(host)
            authority_host = "[%s]" % host if host_ip.version == 6 else host
        except ValueError:
            authority_host = host
        authority = authority_host + ((":%d" % port) if port != 80 else "")
        proc = self._client_proc()
        action, reason = RULES_ENGINE.decide(proc, host)
        STATS["total"] += 1
        STATS["direct" if action == "direct" else "proxy"] += 1
        log("%s 访问 %s → %s（%s）" % (proc, host, "直连" if action == "direct" else "代理", reason))
        use_up = action == "proxy"
        up = get_upstream() if use_up else None
        strict = leak_blocked()
        if use_up and not up:
            if strict:
                log("多功能订阅没就绪，已拦截，没有回退直连", "错误")
                self._deny(503, "节点未就绪")
                return
            use_up = False
            log("暂无可用上游，自动改用直连", "自动")
        target = None
        TRAFFIC["conn"] += 1
        counted = True
        try:
            if use_up and str(up[2]).lower() == "socks":
                # SOCKS5 提供的是到目标站点的隧道，HTTP 请求必须使用 origin-form。
                target = _connect_upstream(up, host, port)
                req_target = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
                proxy_auth = None
            elif use_up:
                # 普通 HTTP 代理使用 absolute-form；不能对其发送 CONNECT 隧道。
                target = _connect_upstream_socket(up, timeout=4)
                req_target = (raw_url if parsed.scheme and parsed.netloc else
                              "http://%s%s" % (authority, (parsed.path or "/")
                                               + (("?" + parsed.query) if parsed.query else "")))
                user, pw = _upstream_auth(up)
                proxy_auth = _http_auth_line(user, pw) if user else None
            else:
                target = _connect_direct(host, port, timeout=6)
                req_target = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")
                proxy_auth = None
            lines = [
                "%s %s HTTP/1.1" % (self.command, req_target),
                "Host: %s" % authority,
            ]
            # 客户端发来的 Proxy-Authorization 属于本地代理认证域，绝不能泄漏给上游/源站。
            connection_tokens = set()
            for value in _header_values(self.headers, "Connection"):
                connection_tokens.update(x.strip().lower() for x in str(value).split(",") if x.strip())
            skip = {"host", "proxy-connection", "proxy-authorization", "proxy-authenticate",
                    "connection", "keep-alive", "content-length", "te", "trailer", "upgrade"}
            skip.update(connection_tokens)
            for k, v in self.headers.items():
                if k.lower() not in skip:
                    lines.append("%s: %s" % (k, v))
            if proxy_auth:
                lines.append(proxy_auth)
            if is_chunked:
                pass          # 原样转发客户端的 chunked framing（Transfer-Encoding 头已保留）
            elif body or self.command in ("POST", "PUT", "PATCH") or _header_values(self.headers, "Content-Length"):
                lines.append("Content-Length: %d" % len(body))
            if is_upgrade:
                lines.append("Connection: Upgrade")
                lines.append("Upgrade: %s" % upgrade_proto)
            else:
                lines.append("Connection: close")
            payload = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1", "ignore") + body
            TRAFFIC["up"] += len(payload)
            target.sendall(payload)
            if is_upgrade:
                # 先读目标响应头：101 才切换为双向隧道，其它状态码按普通响应转发
                target.settimeout(20)
                head_buf = bytearray()
                while b"\r\n\r\n" not in head_buf and len(head_buf) < 65536:
                    chunk = target.recv(4096)
                    if not chunk:
                        break
                    head_buf.extend(chunk)
                if not head_buf:
                    raise RuntimeError("Upgrade 请求没有收到目标响应")
                TRAFFIC["down"] += len(head_buf)
                self.connection.sendall(bytes(head_buf))
                first_line = bytes(head_buf).split(b"\r\n", 1)[0]
                parts = first_line.split()
                try:
                    status = int(parts[1]) if len(parts) > 1 else 0
                except ValueError:
                    status = 0
                if status == 101:
                    # 协议已切换：双向原始字节流直到双方 EOF / 空闲超时（_pump 自己计数）
                    TRAFFIC["conn"] -= 1
                    counted = False
                    _pump(self.connection, target)
                    return
            while True:
                data = target.recv(65536)
                if not data:
                    break
                TRAFFIC["down"] += len(data)
                self.connection.sendall(data)
        except Exception as e:
            if use_up and strict:
                log("多功能订阅请求失败（%s），已拦截，没有回退直连" % e, "错误")
                self._deny(502, str(e))
            else:
                log("请求 %s 失败：%s" % (host, e), "警告")
        finally:
            if counted:
                TRAFFIC["conn"] -= 1
            try:
                if target:
                    target.close()
            except Exception:
                pass
            self.close_connection = True

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _plain_http


class ProxyServer(_ListenPortMixin, ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


class PACServer(_ListenPortMixin, ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


class PACHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    body = b""

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = build_pac()
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


# ============================================================
# 托盘（纯系统 API，无第三方依赖）
# ============================================================
class TrayIcon:
    def __init__(self, hwnd, icon_path, on_show, on_exit):
        self.hwnd = hwnd
        self.on_show = on_show
        self.on_exit = on_exit
        self.hicon = None
        self.notify = None
        if not IS_WIN:
            return
        try:
            path = str(icon_path)
            if Path(path).exists():
                self.hicon = user32.LoadImageW(
                    0, path, 1, 0, 0, 0x10
                )  # IMAGE_ICON, LR_LOADFROMFILE
            self.notify = NOTIFYICONDATAW()
            self.notify.cbSize = ctypes.sizeof(self.notify)
            self.notify.hwnd = hwnd
            self.notify.uID = 1001
            self.notify.uFlags = 1 | 2 | 4  # MESSAGE | ICON | TIP
            self.notify.uCallbackMessage = 0x0400 + 100
            self.notify.hIcon = self.hicon
            self.notify.szTip.value = "智能路由 · 自动分流"
            shell32.Shell_NotifyIconW(0, ctypes.byref(self.notify))  # NIM_ADD
        except Exception as e:
            log("托盘图标创建失败（不影响使用）：%s" % e, "警告")

    def remove(self):
        if self.notify and IS_WIN:
            try:
                shell32.Shell_NotifyIconW(2, ctypes.byref(self.notify))  # NIM_DELETE
            except Exception:
                pass


if IS_WIN:
    import ctypes.wintypes as _wt

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", DWORD), ("Data2", ctypes.c_ushort),
                    ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", DWORD),
            ("hwnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", DWORD),
            ("dwStateMask", DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeout", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", DWORD),
            ("guidItem", GUID),
            ("hBalloonIcon", wintypes.HICON),
        ]

    shell32 = ctypes.windll.shell32


# ============================================================
# 面板：深色科技风
# ============================================================
BG = "#0b1220"
CARD = "#131c2e"
FG = "#e8f0ff"
MUTED = "#8fa3c0"
ACCENT = "#2f9bff"
GREEN = "#37d399"
AMBER = "#ffb648"
RED = "#ff5f6d"


def build_gui(config):
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import ttk, messagebox, simpledialog

    root = tk.Tk()
    root.title("智能路由 · 全自动分流")
    root.geometry("1000x720")
    root.minsize(900, 650)
    root.configure(bg=BG)
    try:
        icon = find_icon()
        if icon is not None:
            root.iconbitmap(str(icon))
    except Exception:
        pass

    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(".", background=BG, foreground=FG, fieldbackground=CARD,
                    bordercolor="#2b3d5c", font=("微软雅黑", 10))
    style.configure("TFrame", background=BG)
    style.configure("Card.TFrame", background=CARD, relief="flat", borderwidth=1)
    style.configure("TLabel", background=BG, foreground=FG, font=("微软雅黑", 10))
    style.configure("Muted.TLabel", background=BG, foreground=MUTED)
    style.configure("Title.TLabel", background=BG, foreground=FG,
                    font=("微软雅黑", 20, "bold"))
    style.configure("Sub.TLabel", background=BG, foreground=ACCENT,
                    font=("微软雅黑", 10))
    style.configure("TNotebook", background=BG, borderwidth=0)
    style.configure("TNotebook.Tab", background="#162136", foreground=MUTED,
                    padding=(16, 9), font=("微软雅黑", 10))
    style.map("TNotebook.Tab",
              background=[("selected", CARD), ("active", "#1f3150")],
              foreground=[("selected", ACCENT), ("active", FG)])

    # ────────────────────────────────────────────────────────
    # 自绘凹凸按钮：Canvas 画真实斜面（左上高光 / 右下阴影），
    # 按下时高光与阴影互换、文字下沉 1px，凹凸感一眼可见
    # ────────────────────────────────────────────────────────
    def _mix(c1, c2, r):
        c1 = c1.lstrip("#")
        c2 = c2.lstrip("#")
        a = [int(c1[i:i + 2], 16) for i in (0, 2, 4)]
        b = [int(c2[i:i + 2], 16) for i in (0, 2, 4)]
        return "#%02x%02x%02x" % tuple(int(a[i] + (b[i] - a[i]) * r) for i in range(3))

    def _lite(c, r=0.34):
        return _mix(c, "#ffffff", r)

    def _dark(c, r=0.36):
        return _mix(c, "#000000", r)

    BTN_BASE = {
        "default": "#23364f",
        "accent": "#1a7fd4",
        "go": "#1d7a58",
        "warn": "#8a5f16",
        "danger": "#8e2f3d",
    }
    BTN_FG = {"accent": "#ffffff"}

    class BevelButton(tk.Canvas):
        """真实凹凸按钮。
        凸起 = 双层斜角（左上两层高光 + 右下两层阴影）+ 右下外投影；
        按下 = 亮暗互换 + 面整体右下沉 2px + 投影消失，形成明显「按进去」的观感。"""

        S = 4          # 外投影厚度
        T = 3          # 每层斜角厚度（共两层 = 6px 倒角）

        def __init__(self, master, text, kind="default", command=None,
                     padx=24, pady=12, font=("微软雅黑", 10, "bold"),
                     parent_bg=BG, min_width=0, **kw):
            self._zh = text
            self._text = L(text)
            self._kind = kind
            self._base = BTN_BASE.get(kind, BTN_BASE["default"])
            self._fg = BTN_FG.get(kind, "#ffffff")
            self._cmd = command
            self._font = font
            self._padx, self._pady, self._min_w = padx, pady, min_width
            self._state = "normal"
            try:
                fnt = tkfont.Font(font=font)
                tw = fnt.measure(self._text)
                th = fnt.metrics("linespace")
            except Exception:
                tw, th = len(self._text) * 14, 18
            w = max(tw + padx * 2, min_width) + self.S + 4
            h = th + pady * 2 + self.S + 4
            self._rw, self._rh = w, h
            tk.Canvas.__init__(self, master, width=w, height=h,
                               highlightthickness=0, bd=0, bg=parent_bg,
                               cursor="hand2", takefocus=1, **kw)
            self.bind("<Configure>", self._on_conf)
            self.bind("<Enter>", lambda e: self._set("hover"))
            self.bind("<Leave>", lambda e: self._set("normal"))
            self.bind("<ButtonPress-1>", lambda e: self._set("pressed"))
            self.bind("<ButtonRelease-1>", self._on_release)
            self._render(w, h)

        # --- 事件 ---
        def _on_conf(self, e):
            if e.width > 1 and e.height > 1:
                self._render(e.width, e.height)

        def _on_release(self, e):
            inside = 0 <= e.x <= self.winfo_width() and 0 <= e.y <= self.winfo_height()
            self._set("hover" if inside else "normal")
            if inside and callable(self._cmd):
                try:
                    self._cmd()
                except Exception as e:
                    log("按钮操作出错：%s" % e, "错误")

        def _set(self, st):
            if self._state == st:
                return
            self._state = st
            self._render(self.winfo_width() or self._rw,
                         self.winfo_height() or self._rh)

        def retranslate(self):
            """切换界面语言后：换文字并按新文字重算宽度"""
            self._text = L(self._zh)
            try:
                fnt = tkfont.Font(font=self._font)
                tw = fnt.measure(self._text)
                th = fnt.metrics("linespace")
                w = max(tw + self._padx * 2, self._min_w) + self.S + 4
                h = th + self._pady * 2 + self.S + 4
                self._rw, self._rh = w, h
                self.configure(width=w, height=h)
            except Exception:
                pass
            self._render(self.winfo_width() or self._rw,
                         self.winfo_height() or self._rh)

        # --- 绘制 ---
        def _render(self, w, h):
            self.delete("all")
            st = self._state
            base, fg = self._base, self._fg
            if st == "pressed":
                base = _dark(base, 0.44)
                fg = "#ffffff"
            elif st == "hover":
                base = _lite(base, 0.20)
                fg = "#ffffff"
            pressed = (st == "pressed")

            S, T = self.S, self.T
            # 按钮面位置：按下时整体右下沉 2px
            off = 2 if pressed else 0
            x0, y0 = off, off
            x1 = w - S + off
            y1 = h - S + off

            # 1) 外投影（凸起时才有；按下后投影被机身盖住 = 陷进去）
            if not pressed:
                self.create_rectangle(x0 + S, y0 + S, x1 + S, y1 + S,
                                      fill="#000000", outline="")
                # 投影外侧再补一层过渡，让"离地"更明显
                self.create_rectangle(x0 + S + 1, y0 + S + 1, x1 + S + 1, y1 + S + 1,
                                      fill="#03060b", outline="")

            # 2) 机身底色
            self.create_rectangle(x0, y0, x1, y1,
                                  fill=base, outline=_dark(base, 0.82))

            # 3) 双层斜角
            if pressed:
                tl_outer, tl_inner = _dark(base, 0.58), _dark(base, 0.34)
                br_outer, br_inner = _lite(base, 0.34), _lite(base, 0.16)
            else:
                tl_outer, tl_inner = _lite(base, 0.80), _lite(base, 0.40)
                br_outer, br_inner = _dark(base, 0.62), _dark(base, 0.34)

            def _bevel(inset, t, c_tl, c_br):
                a0, b0 = x0 + inset, y0 + inset
                a1, b1 = x1 - inset, y1 - inset
                # 上、左（高光侧）
                self.create_polygon(a0, b0, a1, b0, a1 - t, b0 + t, a0 + t, b0 + t,
                                    fill=c_tl, outline="")
                self.create_polygon(a0, b0, a0 + t, b0 + t, a0 + t, b1 - t, a0, b1,
                                    fill=c_tl, outline="")
                # 下、右（阴影侧）
                self.create_polygon(a0, b1, a0 + t, b1 - t, a1 - t, b1 - t, a1, b1,
                                    fill=c_br, outline="")
                self.create_polygon(a1, b0, a1, b1, a1 - t, b1 - t, a1 - t, b0 + t,
                                    fill=c_br, outline="")

            _bevel(1, T, tl_outer, br_outer)
            _bevel(1 + T, T, tl_inner, br_inner)

            # 4) 中心平面
            px0, py0 = x0 + 1 + T * 2, y0 + 1 + T * 2
            px1, py1 = x1 - 1 - T * 2, y1 - 1 - T * 2
            self.create_rectangle(px0, py0, px1, py1, fill=base, outline="")

            # 4.1) 按下时，在平面内侧压一圈内阴影（顶+左最强），像被按进去
            if pressed:
                e = 3
                self.create_polygon(px0, py0, px1, py0, px1 - e, py0 + e, px0 + e, py0 + e,
                                    fill=_dark(base, 0.38), outline="")
                self.create_polygon(px0, py0, px0 + e, py0 + e, px0 + e, py1 - e, px0, py1,
                                    fill=_dark(base, 0.26), outline="")
                self.create_polygon(px0, py1, px0 + e, py1 - e, px1 - e, py1 - e, px1, py1,
                                    fill=_lite(base, 0.10), outline="")
                self.create_polygon(px1, py0, px1, py1, px1 - e, py1 - e, px1 - e, py0 + e,
                                    fill=_lite(base, 0.10), outline="")

            # 5) 文字（按下时再多沉 1px）
            dy = 1 if pressed else 0
            self.create_text((x0 + x1) // 2 + dy, (y0 + y1) // 2 + dy,
                             text=self._text, fill=fg, font=self._font,
                             anchor="center")

    def btn(parent, text, command=None, kind="default", **kw):
        return BevelButton(parent, text, kind=kind, command=command, **kw)

    class ToggleSwitch(tk.Frame):
        """胶囊滑动开关。点开关或点文字都能切换，滑块带 150ms 缓动。

        用法和 ttk.Checkbutton 完全一致：传 variable + command，
        回调里读 variable.get() 就是新状态。
        轨道：关 = 深灰底 + 灰白滑块；开 = 主题蓝底 + 纯白滑块（带投影）。"""

        TRACK_OFF = "#2b4462"
        KNOB_OFF = "#93a7c0"

        def __init__(self, master, text="", variable=None, command=None,
                     parent_bg=BG, width=46, height=24, fg=FG,
                     font=("微软雅黑", 10), padx=8):
            tk.Frame.__init__(self, master, bg=parent_bg)
            self._zh_text = text
            self._var = variable if variable is not None else tk.BooleanVar(value=False)
            self._cmd = command
            self._wp, self._hp = width, height
            self._pos = 1.0 if bool(self._var.get()) else 0.0
            self._hover = False
            self._job = None
            self.cv = tk.Canvas(self, width=width + 2, height=height + 2,
                                bg=parent_bg, highlightthickness=0, bd=0,
                                cursor="hand2", takefocus=0)
            self.cv.pack(side="left")
            self.cv.bind("<Button-1>", self._click)
            self.cv.bind("<Enter>", lambda e: self._set_hover(True))
            self.cv.bind("<Leave>", lambda e: self._set_hover(False))
            self._lbl = None
            if text:
                self._lbl = tk.Label(self, text=L(text), bg=parent_bg, fg=fg,
                                     font=font, cursor="hand2")
                self._lbl._zh_text = text
                self._lbl.pack(side="left", padx=(padx, 0))
                self._lbl.bind("<Button-1>", self._click)
                self._lbl.bind("<Enter>", lambda e: self._set_hover(True))
                self._lbl.bind("<Leave>", lambda e: self._set_hover(False))
            try:
                self._var.trace_add("write", lambda *a: self._sync())
            except Exception:
                self._var.trace("w", lambda *a: self._sync())
            self._draw()

        def retranslate(self):
            if self._lbl is not None:
                self._lbl.configure(text=L(self._zh_text))

        def _sync(self):
            """外部 set 了 variable（例如启动时回填配置）→ 滑块自己滑过去"""
            self._slide(1.0 if bool(self._var.get()) else 0.0)

        def _click(self, _=None):
            self._var.set(not bool(self._var.get()))
            if callable(self._cmd):
                try:
                    self._cmd()
                except Exception as e:
                    log("开关操作出错：%s" % e, "错误")

        def _set_hover(self, on):
            if self._hover != on:
                self._hover = on
                self._draw()

        def _slide(self, target):
            if self._job:
                try:
                    self.cv.after_cancel(self._job)
                except Exception:
                    pass
                self._job = None
            step = 0.2

            def tick():
                d = target - self._pos
                if abs(d) <= step:
                    self._pos = target
                    self._job = None
                    self._draw()
                    return
                self._pos += step if d > 0 else -step
                self._draw()
                try:
                    self._job = self.cv.after(12, tick)
                except Exception:
                    self._job = None

            tick()

        def _draw(self):
            c = self.cv
            try:
                c.delete("all")
            except Exception:
                return
            w, h = self._wp, self._hp
            x0, y0, x1, y1 = 1, 1, w + 1, h + 1
            on = self._pos
            track = _mix(self.TRACK_OFF, ACCENT, on * 0.92)
            if self._hover:
                track = _lite(track, 0.12)
            edge = _dark(track, 0.42)
            r = h / 2
            # 胶囊轨道 = 左右两个整圆 + 中间矩形（矩形不描边，上下用细线补）
            c.create_oval(x0, y0, x0 + h, y1, fill=track, outline=edge)
            c.create_oval(x1 - h, y0, x1, y1, fill=track, outline=edge)
            c.create_rectangle(x0 + r, y0, x1 - r, y1, fill=track, outline="")
            c.create_line(x0 + r, y0 + 0.5, x1 - r, y0 + 0.5, fill=edge)
            c.create_line(x0 + r, y1 - 0.5, x1 - r, y1 - 0.5, fill=edge)
            # 滑块：先画投影，再画本体
            kr = h / 2 - 3
            kx = (x0 + r) + (x1 - x0 - h) * on
            ky = (y0 + y1) / 2
            knob = _mix(self.KNOB_OFF, "#ffffff", on)
            c.create_oval(kx - kr, ky - kr + 1.6, kx + kr, ky + kr + 1.6,
                          fill=_dark(track, 0.52), outline="")
            c.create_oval(kx - kr, ky - kr, kx + kr, ky + kr,
                          fill=knob, outline=_mix(knob, "#000000", 0.14))

    style.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=FG,
                    bordercolor="#2b3d5c", rowheight=26)
    style.map("Treeview", background=[("selected", "#1d4f80")])
    style.configure("Treeview.Heading", background="#1b2b45", foreground=ACCENT,
                    relief="raised", borderwidth=1, padding=(6, 5),
                    font=("微软雅黑", 10, "bold"))
    style.map("Treeview.Heading", background=[("active", "#2b5588")])
    style.configure("TEntry", fieldbackground="#0d1a2c", foreground=FG,
                    borderwidth=1, padding=(5, 4))
    style.configure("TCombobox", fieldbackground="#0d1a2c", background="#1b2b45",
                    foreground=FG, arrowcolor=ACCENT, borderwidth=1, padding=(5, 4),
                    selectbackground="#1b2b45", selectforeground=FG)
    style.map("TCombobox", fieldbackground=[("readonly", "#0d1a2c")],
              foreground=[("readonly", FG)])
    style.configure("TCheckbutton", background=BG, foreground=FG,
                    font=("微软雅黑", 10))
    style.map("TCheckbutton", background=[("active", BG)],
              foreground=[("active", ACCENT)])
    root.option_add("*TCombobox*Listbox.background", "#0d1a2c")
    root.option_add("*TCombobox*Listbox.foreground", FG)
    root.option_add("*TCombobox*Listbox.selectBackground", "#1d4f80")
    root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")

    # ---------- 顶部 ----------
    top = ttk.Frame(root, padding=(18, 12, 18, 6))
    top.pack(fill="x")
    ttk.Label(top, text="智能路由", style="Title.TLabel").pack(side="left")
    _sub_zh = "  SMART ROUTE v%s  ·  智能 / 自动 / 科技" % APP_VERSION
    sub_lbl = ttk.Label(top, text=L("  SMART ROUTE v%s  ·  智能 / 自动 / 科技") % APP_VERSION,
                        style="Sub.TLabel")
    sub_lbl._no_tr = True
    sub_lbl.pack(side="left", pady=(9, 0))

    def _socks_tip():
        p = globals().get("SOCKS_PORT", 1080)
        return ("  ·  SOCKS5 127.0.0.1:%d" % p) if globals().get("SOCKS_SERVER") else ""

    status_key = {"s": "● 系统接管中"}
    status_var = tk.StringVar(value="")

    def set_status(zh):
        """记录中文原文再按当前语言显示，切换语言后重刷也保持正确"""
        status_key["s"] = zh
        status_var.set(L(zh) + _socks_tip())

    set_status("● 系统接管中")
    status_lbl = ttk.Label(top, textvariable=status_var, font=("微软雅黑", 11, "bold"),
                           foreground=GREEN, background=BG)
    status_lbl.pack(side="right", pady=(9, 0))

    # 统计信息条
    stats = ttk.Frame(root, style="Card.TFrame", padding=(14, 8))
    stats.pack(fill="x", padx=18, pady=(6, 4))
    up_var = tk.StringVar(value=L("当前出口：扫描中…"))
    count_var = tk.StringVar(value=L("请求 %d  ·  直连 %d  ·  代理 %d  ·  连接 %d") % (0, 0, 0, 0))
    traffic_var = tk.StringVar(value="↑ 0 B/s  ↓ 0 B/s")
    ttk.Label(stats, textvariable=up_var, style="Muted.TLabel").pack(side="left")
    ttk.Label(stats, textvariable=count_var, style="Muted.TLabel").pack(side="right")
    ttk.Label(stats, textvariable=traffic_var, style="Muted.TLabel").pack(side="right", padx=(0, 18))

    # ---------- 左侧导航栏 + 右侧内容区 ----------
    shell = ttk.Frame(root)
    shell.pack(fill="both", expand=True, padx=16, pady=4)
    nav = tk.Frame(shell, bg=CARD, width=152)
    nav.pack(side="left", fill="y", padx=(0, 12))
    nav.pack_propagate(False)
    tk.Label(nav, text="SmartRoute", bg=CARD, fg=FG, anchor="w",
             font=("微软雅黑", 12, "bold"), padx=14, pady=2).pack(fill="x", pady=(12, 0))
    tk.Label(nav, text="功能导航", bg=CARD, fg=MUTED, anchor="w",
             font=("微软雅黑", 8), padx=14, pady=2).pack(fill="x", pady=(0, 8))
    tk.Frame(nav, bg="#22324d", height=1).pack(fill="x", padx=10, pady=(0, 6))
    content = ttk.Frame(shell)
    content.pack(side="left", fill="both", expand=True)
    _pages = []
    _nav_rows = {}
    _cur_page = {"f": None}
    PICK_CTL = {"hide": None, "owner": None}

    def _show_page(frame):
        _cur_page["f"] = frame
        if (PICK_CTL.get("hide") and PICK_CTL.get("owner") is not None
                and frame is not PICK_CTL["owner"]):
            try:
                PICK_CTL["hide"]()
            except Exception:
                pass
        for f, _t in _pages:
            if f is frame:
                f.pack(fill="both", expand=True)
            else:
                f.pack_forget()
        for f, (row, bar, lb) in _nav_rows.items():
            if f is frame:
                row.configure(bg="#1d4f80")
                bar.configure(bg=ACCENT)
                lb.configure(bg="#1d4f80", fg="#ffffff", font=("微软雅黑", 10, "bold"))
            else:
                row.configure(bg=CARD)
                bar.configure(bg=CARD)
                lb.configure(bg=CARD, fg=FG, font=("微软雅黑", 10))

    def _register_page(frame, title):
        """在左侧导航栏里加一项，点击切到对应页面；第一项默认显示"""
        row = tk.Frame(nav, bg=CARD, cursor="hand2")
        row.pack(fill="x", pady=1)
        bar = tk.Frame(row, bg=CARD, width=3)
        bar.pack(side="left", fill="y")
        lb = tk.Label(row, text=title, bg=CARD, fg=FG, anchor="w",
                      font=("微软雅黑", 10), padx=12, pady=10, cursor="hand2")
        lb.pack(side="left", fill="x", expand=True)
        _nav_rows[frame] = (row, bar, lb)
        _pages.append((frame, title))

        def hover_on(_e):
            if _cur_page["f"] is not frame:
                row.configure(bg="#182740")
                lb.configure(bg="#182740")

        def hover_off(_e):
            if _cur_page["f"] is not frame:
                row.configure(bg=CARD)
                lb.configure(bg=CARD)

        for w in (row, bar, lb):
            w.bind("<Button-1>", lambda e, f=frame: _show_page(f))
            w.bind("<Enter>", hover_on)
            w.bind("<Leave>", hover_off)
        if _cur_page["f"] is None:
            _show_page(frame)

    # ---------- 智能总览 ----------
    ov = ttk.Frame(content, padding=14)
    _register_page(ov, "智能总览")
    card = ttk.Frame(ov, style="Card.TFrame", padding=18)
    card.pack(fill="x")
    ttk.Label(card, text="程序已在后台全自动运行", font=("微软雅黑", 14, "bold"),
              foreground=ACCENT, background=CARD).pack(anchor="w")
    tips = [
        "● 自动接管系统代理：所有网站先经过本机智能判断，再决定直连还是代理。",
        "● 自动识别进程：每个连接会显示是哪个软件发起的，可按软件单独设置。",
        "● 自动发现上游：不用填地址和端口，程序会自己扫描本机/局域网的代理软件。",
        "● 自动防断网：代理没开或上游失效时自动直连，网络不会中断。",
    ]
    for t in tips:
        ttk.Label(card, text=t, background=CARD, foreground=FG,
                  font=("微软雅黑", 10), wraplength=860).pack(anchor="w", pady=4)

    row = ttk.Frame(ov, padding=(0, 12, 0, 0))
    row.pack(fill="x")
    ttk.Label(row, text="名词解释：", foreground=MUTED).pack(side="left")
    ttk.Label(row, text="直连", foreground=GREEN).pack(side="left", padx=(10, 2))
    ttk.Label(row, text="= 不经过代理，国内网站/系统更新走这里", foreground=MUTED).pack(side="left")
    ttk.Label(row, text="代理", foreground=AMBER).pack(side="left", padx=(18, 2))
    ttk.Label(row, text="= 通过你的代理软件访问，Google/GitHub 等走这里", foreground=MUTED).pack(side="left")
    row2 = ttk.Frame(ov)
    row2.pack(fill="x", pady=(4, 0))
    ttk.Label(row2, text="　　　　　　", foreground=MUTED).pack(side="left")
    ttk.Label(row2, text="智能", foreground=ACCENT).pack(side="left", padx=(0, 2))
    ttk.Label(row2, text="= 程序自动判断，默认模式", foreground=MUTED).pack(side="left")

    def do_scan_up():
        scan_upstream()
        root.after(0, refresh_up)
        root.after(0, refresh_profile_combo)

    btns = ttk.Frame(ov, padding=(0, 14, 0, 0))
    btns.pack(fill="x")
    btn(btns, "一键体检", kind="go", command=lambda: open_health_dialog()
        ).pack(side="left", padx=(0, 10))
    btn(btns, "重新接管", kind="go",
        command=lambda: do_takeover()).pack(side="left", padx=(0, 10))
    btn(btns, "恢复系统代理", kind="warn",
        command=lambda: do_restore_proxy()).pack(side="left", padx=(0, 10))
    btn(btns, "⟳ 重新扫描上游",
        command=lambda: threading.Thread(target=do_scan_up, daemon=True).start()
        ).pack(side="left", padx=(0, 10))
    btn(btns, "⟳ 检查更新", command=lambda: open_updater()).pack(side="left")

    btns2 = ttk.Frame(ov, padding=(0, 8, 0, 0))
    btns2.pack(fill="x")
    btn(btns2, "导出配置", command=lambda: do_export_config()).pack(side="left", padx=(0, 10))
    btn(btns2, "导入配置", command=lambda: do_import_config()).pack(side="left", padx=(0, 10))
    btn(btns2, "恢复出厂设置", kind="danger", command=lambda: do_factory_reset()
        ).pack(side="left", padx=(0, 10))
    btn(btns2, "退出程序", command=lambda: do_exit()).pack(side="left")

    auto_row = ttk.Frame(ov, padding=(0, 12, 0, 0))
    auto_row.pack(fill="x")
    auto_var = tk.BooleanVar(value=autostart_enabled())

    def on_autostart():
        want = bool(auto_var.get())
        ok, msg = set_autostart(want)
        log(msg, "自动" if ok else "警告")
        if not ok:
            auto_var.set(autostart_enabled())

    ToggleSwitch(auto_row, "开机自启（登录后自动在托盘运行）", auto_var,
                 command=on_autostart, parent_bg=BG).pack(side="left")

    guard_var = tk.BooleanVar(value=bool(guard_cfg().get("enabled", True)))

    def on_guard():
        guard_cfg()["enabled"] = bool(guard_var.get())
        save_rules_quiet()
        log("系统代理守护已%s" % ("开启：被其它软件改掉系统代理后会自动接管回来"
                                  if guard_var.get() else "关闭"), "自动")

    ToggleSwitch(auto_row, "系统代理守护（被其它软件改后自动接回）", guard_var,
                 command=on_guard, parent_bg=BG).pack(side="left", padx=(24, 0))

    en_var = tk.BooleanVar(value=(LANG[0] == "en"))

    def on_lang():
        code = "en" if en_var.get() else "zh"
        RULES["lang"] = code
        LANG[0] = code
        save_rules_quiet()
        apply_language()
        log("界面语言已切换为 English" if code == "en" else "界面语言已切换为中文", "自动")

    ToggleSwitch(auto_row, "English", en_var, command=on_lang,
                 parent_bg=BG).pack(side="left", padx=(24, 0))

    # ---------- 进程分流（附加功能） ----------
    proc_tab = ttk.Frame(content, padding=12)
    _register_page(proc_tab, "进程分流")
    proc_tab.rowconfigure(1, weight=1)   # 只有表格行可伸缩
    proc_tab.columnconfigure(0, weight=1)

    ttk.Label(proc_tab,
              text="附加功能：从运行中的软件里直接勾选，不用手写进程名。"
                   "处理方式：直连 = 不经过代理，代理 = 走你的代理软件，智能（默认）= 自动判断",
              foreground=MUTED, wraplength=760).grid(row=0, column=0, sticky="w", pady=(0, 10))

    # 表格容器：只占第 1 行，不抢占底部空间
    tree_box = ttk.Frame(proc_tab, style="Card.TFrame")
    tree_box.grid(row=1, column=0, sticky="nsew")
    tree_box.rowconfigure(0, weight=1)
    tree_box.columnconfigure(0, weight=1)
    cols = ("name", "pid", "rule")
    tree = ttk.Treeview(tree_box, columns=cols, show="headings", selectmode="extended")
    for c, t, w in (("name", "进程名", 320), ("pid", "进程号", 110), ("rule", "处理方式", 200)):
        tree.heading(c, text=t)
        tree.column(c, width=w, anchor="w")
    tree.grid(row=0, column=0, sticky="nsew", padx=(4, 0), pady=4)
    sb = ttk.Scrollbar(tree_box, orient="vertical", command=tree.yview)
    sb.grid(row=0, column=1, sticky="ns", pady=4, padx=(0, 4))
    tree.configure(yscrollcommand=sb.set)

    # 搜索框：第 2 行
    search_row = ttk.Frame(proc_tab)
    search_row.grid(row=2, column=0, sticky="ew", pady=(8, 0))
    ttk.Label(search_row, text="搜索进程：", foreground=MUTED).pack(side="left")
    search_var = tk.StringVar()
    search_entry = ttk.Entry(search_row, textvariable=search_var, width=32)
    search_entry.pack(side="left", padx=(4, 0))

    # 操作按钮：第 3 行，均匀铺开
    pbtns = ttk.Frame(proc_tab)
    pbtns.grid(row=3, column=0, sticky="ew", pady=(10, 4))
    for i in range(5):
        pbtns.columnconfigure(i, weight=1)
    btn(pbtns, "⟳ 刷新进程", command=lambda: refresh_procs()
        ).grid(row=0, column=0, sticky="ew", padx=(0, 6))
    btn(pbtns, "走代理", kind="warn", command=lambda: set_proc_rule("proxy")
        ).grid(row=0, column=1, sticky="ew", padx=6)
    btn(pbtns, "走直连", kind="go", command=lambda: set_proc_rule("direct")
        ).grid(row=0, column=2, sticky="ew", padx=6)
    btn(pbtns, "删除规则", kind="danger", command=lambda: set_proc_rule(None)
        ).grid(row=0, column=3, sticky="ew", padx=6)
    btn(pbtns, "+ 手动添加", command=lambda: add_proc_manual()
        ).grid(row=0, column=4, sticky="ew", padx=(6, 0))

    # ---------- 域名规则 ----------
    # ---------- 域名规则 ----------
    dom_tab = ttk.Frame(content, padding=12)
    _register_page(dom_tab, "域名规则")
    dom_tab.rowconfigure(1, weight=1)
    dom_tab.columnconfigure(0, weight=1)
    ttk.Label(dom_tab, text="规则越具体越优先：进程规则 > 域名规则 > 智能判断。"
                           "处理方式：直连 = 不经过代理，代理 = 走你的代理软件",
              foreground=MUTED, wraplength=760).grid(row=0, column=0, sticky="w", pady=(0, 10))
    dom_box = ttk.Frame(dom_tab, style="Card.TFrame")
    dom_box.grid(row=1, column=0, sticky="nsew")
    dom_box.rowconfigure(0, weight=1)
    dom_box.columnconfigure(0, weight=1)
    dtree = ttk.Treeview(dom_box, columns=("suffix", "action"), show="headings")
    dtree.heading("suffix", text="域名后缀")
    dtree.heading("action", text="处理方式")
    dtree.column("suffix", width=450, anchor="w")
    dtree.column("action", width=180, anchor="w")
    dtree.grid(row=0, column=0, sticky="nsew", padx=(4, 0), pady=4)
    dsb = ttk.Scrollbar(dom_box, orient="vertical", command=dtree.yview)
    dsb.grid(row=0, column=1, sticky="ns", pady=4, padx=(0, 4))
    dtree.configure(yscrollcommand=dsb.set)
    dbtns = ttk.Frame(dom_tab)
    dbtns.grid(row=2, column=0, sticky="ew", pady=(10, 4))
    dbtns.columnconfigure(0, weight=1)
    dbtns.columnconfigure(1, weight=1)
    btn(dbtns, "+ 添加域名规则", command=lambda: add_domain()
        ).grid(row=0, column=0, sticky="ew", padx=(0, 6))
    btn(dbtns, "删除选中", kind="danger", command=lambda: del_domain()
        ).grid(row=0, column=1, sticky="ew", padx=(6, 0))

    # ---------- 多功能订阅（融合 v2rayN 节点能力）----------
    node_tab = ttk.Frame(content, padding=16)
    _register_page(node_tab, "多功能订阅")
    node_tab.columnconfigure(0, weight=1)

    ttk.Label(node_tab,
              text="独立开关。开了它，「上游代理」自动让位——两个不会同时用，不存在打架。"
                   "关掉就回到上游代理 / 自动扫描。",
              foreground=MUTED).grid(row=0, column=0, sticky="w", pady=(0, 12))

    _nc = core_cfg()
    node_state_var = tk.StringVar(value="")
    node_info_var = tk.StringVar(value=node_summary(_nc.get("node") or {}))
    node_err_var = tk.StringVar(value="")

    card = ttk.Frame(node_tab, style="Card.TFrame")
    card.grid(row=1, column=0, sticky="ew", pady=(0, 12))
    card.columnconfigure(1, weight=1)
    core_lamp = tk.Label(card, text="●", bg=CARD, fg=MUTED, font=("微软雅黑", 18))
    core_lamp.grid(row=0, column=0, padx=(14, 4), pady=(8, 0), sticky="nw")
    tk.Label(card, textvariable=node_state_var, bg=CARD, fg=FG,
             font=("微软雅黑", 12, "bold")).grid(row=0, column=1, sticky="w", pady=(10, 0))
    tk.Label(card, textvariable=node_info_var, bg=CARD, fg=ACCENT,
             font=("微软雅黑", 10)).grid(row=1, column=1, sticky="w", pady=(2, 2))
    node_err_lbl = tk.Label(card, textvariable=node_err_var, bg=CARD, fg=RED,
                            font=("微软雅黑", 9), wraplength=760, justify="left")
    node_err_lbl.grid(row=2, column=1, columnspan=2, sticky="w", pady=(0, 8))
    card.rowconfigure(2, minsize=4)

    # 粘贴链接（① 标号直接放在输入框左边，省一行高度）
    link_row = ttk.Frame(node_tab)
    link_row.grid(row=2, column=0, sticky="ew", pady=(0, 10))
    link_row.columnconfigure(1, weight=1)
    ttk.Label(link_row, text="① 链接 / 订阅", foreground=MUTED,
              font=("微软雅黑", 9)).grid(row=0, column=0, padx=(0, 8))
    link_var = tk.StringVar(value=str(_nc.get("link") or ""))
    tk.Entry(link_row, textvariable=link_var, bg="#0d1a2c", fg=FG, insertbackground=FG,
             relief="flat", font=("Consolas", 10), highlightthickness=1,
             highlightbackground="#2b3d5c", highlightcolor=ACCENT).grid(
                 row=0, column=1, sticky="ew", ipady=6, padx=(0, 8))
    btn(link_row, "粘贴", command=lambda: paste_link()).grid(row=0, column=2, padx=(0, 6))
    btn(link_row, "解析", kind="accent", command=lambda: on_parse()).grid(row=0, column=3)
    btn(link_row, "订阅节点", kind="go", command=lambda: on_pick_sub()).grid(
        row=0, column=4, padx=(6, 0))

    # 手动填写
    man = ttk.Frame(node_tab)
    man.grid(row=3, column=0, sticky="ew", pady=(0, 8))

    proto_var = tk.StringVar(value="VMess")
    n_host = tk.StringVar(value=str((_nc.get("node") or {}).get("host") or ""))
    n_port = tk.StringVar(value=str((_nc.get("node") or {}).get("port") or ""))
    n_id = tk.StringVar(value=str((_nc.get("node") or {}).get("id") or ""))
    n_pass = tk.StringVar(value=str((_nc.get("node") or {}).get("pass") or ""))
    n_path = tk.StringVar(value=str((_nc.get("node") or {}).get("path") or ""))
    n_sni = tk.StringVar(value=str((_nc.get("node") or {}).get("sni") or ""))
    net_var = tk.StringVar(value=str((_nc.get("node") or {}).get("net") or "tcp"))
    tls_var = tk.BooleanVar(value=bool((_nc.get("node") or {}).get("tls")))

    def cell(row, label, maker, width=None, expand=False):
        """一格 = 上面小标题 + 下面输入框"""
        f = ttk.Frame(row)
        ttk.Label(f, text=label, foreground=MUTED,
                  font=("微软雅黑", 9)).pack(anchor="w")
        w = maker(f)
        if width:
            w.configure(width=width)
        w.pack(fill="x", pady=(2, 0))
        f.pack(side="left", padx=(0, 12), fill="x", expand=expand)
        return w

    row1 = ttk.Frame(man)
    row1.pack(fill="x")
    ttk.Label(row1, text="② 也可\n手动填", foreground=MUTED,
              font=("微软雅黑", 9)).pack(side="left", padx=(0, 10), anchor="s", pady=(0, 4))
    cell(row1, "协议", lambda p: ttk.Combobox(
        p, textvariable=proto_var, state="readonly",
        values=["VMess", "VLESS", "Trojan", "SS", "SOCKS5", "HTTP"]), width=10)
    cell(row1, "服务器地址", lambda p: ttk.Entry(p, textvariable=n_host), expand=True)
    cell(row1, "端口", lambda p: ttk.Entry(p, textvariable=n_port), width=8)
    cell(row1, "传输方式", lambda p: ttk.Combobox(
        p, textvariable=net_var, state="readonly",
        values=["tcp", "ws", "grpc", "h2"]), width=10)
    tls_cell = ttk.Frame(row1)
    tls_cell.pack(side="left", padx=(0, 12))
    ttk.Label(tls_cell, text="加密", foreground=MUTED,
              font=("微软雅黑", 9)).pack(anchor="w")
    ToggleSwitch(tls_cell, "TLS", tls_var, parent_bg=BG, width=40, height=22,
                 font=("微软雅黑", 9), padx=6).pack(anchor="w", pady=(4, 0))

    row2 = ttk.Frame(man)
    row2.pack(fill="x", pady=(8, 0))
    cell(row2, "ID / UUID（VMess、VLESS 必填）",
         lambda p: ttk.Entry(p, textvariable=n_id), expand=True)
    cell(row2, "密码（Trojan、SS 必填）",
         lambda p: ttk.Entry(p, textvariable=n_pass), width=22)
    cell(row2, "路径（ws / grpc 用）", lambda p: ttk.Entry(p, textvariable=n_path), width=20)
    cell(row2, "SNI / 伪装域名", lambda p: ttk.Entry(p, textvariable=n_sni), expand=True)

    # 开关与测试
    act = ttk.Frame(node_tab)
    act.grid(row=4, column=0, sticky="ew", pady=(4, 0))
    btn(act, "● 启用多功能订阅", kind="go", command=lambda: on_enable()).pack(side="left")
    btn(act, "停用", kind="danger", command=lambda: on_disable()).pack(side="left", padx=8)
    btn(act, "测试节点", kind="warn", command=lambda: on_test()).pack(side="left")

    fb_var = tk.BooleanVar(value=bool(_nc.get("allow_fallback")))

    def on_fallback():
        c = core_cfg()
        c["allow_fallback"] = bool(fb_var.get())
        save_rules()
        if c["allow_fallback"]:
            log("已允许节点连不上时回退直连（注意：会暴露真实 IP）", "警告")
        else:
            log("已开启严格模式：节点连不上就拦截，不会偷跑直连", "自动")
        set_node_state()

    ToggleSwitch(act, "节点不通时允许直连", fb_var, command=lambda: on_fallback(),
                 parent_bg=BG, width=46, height=24).pack(side="left", padx=(18, 0))

    # 历史记录 + 自动化选项
    adv = ttk.Frame(node_tab)
    adv.grid(row=5, column=0, sticky="ew", pady=(8, 0))
    auto_sw_var = tk.BooleanVar(value=bool(_nc.get("auto_switch", True)))
    auto_sub_var = tk.BooleanVar(value=bool(_nc.get("auto_refresh", False)))

    def on_auto_switch():
        c = core_cfg()
        c["auto_switch"] = bool(auto_sw_var.get())
        save_rules()
        log("已%s节点失效时自动换节点" % ("开启" if c["auto_switch"] else "关闭"), "自动")

    def on_auto_refresh():
        c = core_cfg()
        c["auto_refresh"] = bool(auto_sub_var.get())
        save_rules()
        if c["auto_refresh"]:
            log("已开启定时刷新订阅（每 %d 分钟）" % int(c.get("refresh_min") or 60), "自动")
        else:
            log("已关闭定时刷新订阅", "自动")

    btn(adv, "⌛ 历史记录", kind="warn", command=lambda: on_history()
        ).pack(side="left")
    btn(adv, "⟳ 刷新订阅", command=lambda: on_refresh_sub()).pack(side="left", padx=8)
    ToggleSwitch(adv, "节点不通自动换下一个", auto_sw_var,
                 command=lambda: on_auto_switch(), parent_bg=BG,
                 width=46, height=24).pack(side="left", padx=(14, 0))
    ToggleSwitch(adv, "定时刷新订阅", auto_sub_var,
                 command=lambda: on_auto_refresh(), parent_bg=BG,
                 width=46, height=24).pack(side="left", padx=(12, 0))

    # ---------- 上游代理 ----------
    up_tab = ttk.Frame(content, padding=16)
    _register_page(up_tab, "上游代理")
    ttk.Label(up_tab,
              text="上游 = 你要借道的那台代理（局域网里的路由器、另一台电脑、别的代理软件）。"
                   "支持 HTTP / SOCKS5（自动识别）。它和「多功能订阅」二选一：多功能订阅一开，上游自动让位，绝不叠加使用。",
              foreground=MUTED, wraplength=740).pack(anchor="w", pady=(0, 12))

    up_en_var = tk.BooleanVar(value=bool(up_cfg().get("enabled", True)))
    up_excl_var = tk.StringVar(value="")
    head = ttk.Frame(up_tab)
    head.pack(anchor="w", pady=(0, 4))
    ToggleSwitch(head, "启用上游代理", up_en_var,
                 command=lambda: on_up_enabled(), parent_bg=BG,
                 width=54, height=28, font=("微软雅黑", 11, "bold"),
                 padx=10).pack(side="left")
    ttk.Label(head, textvariable=up_excl_var, foreground=AMBER,
              font=("微软雅黑", 9)).pack(side="left", padx=14)

    leak_var = tk.BooleanVar(value=bool(up_cfg().get("allow_fallback", True)))

    def on_up_leak():
        u = up_cfg()
        u["allow_fallback"] = bool(leak_var.get())
        save_rules()
        refresh_up()
        log("上游不通时%s" % ("允许直连（保持网络不断，但会暴露真实 IP）"
                              if u["allow_fallback"] else "禁止直连：已改为拦截"), "自动")

    leak_row = ttk.Frame(up_tab)
    leak_row.pack(anchor="w", pady=(2, 0))
    ToggleSwitch(leak_row, "上游不通时允许直连（关掉 = 拦截，不暴露真实 IP）", leak_var,
                 command=on_up_leak, parent_bg=BG).pack(side="left")

    dns_safe_var = tk.BooleanVar(value=bool(dns_cfg().get("safe")))

    def on_safe_dns():
        d = dns_cfg()
        d["safe"] = bool(dns_safe_var.get())
        save_rules()
        if d["safe"]:
            log("安全 DNS 已开启：域名经代理 DoH 解析（%s），防止本地 DNS 泄漏；首次解析稍慢"
                % d.get("server"), "自动")
        else:
            log("安全 DNS 已关闭：域名解析走系统 DNS", "自动")
        refresh_up()

    dns_row = ttk.Frame(up_tab)
    dns_row.pack(anchor="w", pady=(2, 0))
    ToggleSwitch(dns_row, "安全 DNS：域名经代理 DoH 解析（防 DNS 泄漏）", dns_safe_var,
                 command=on_safe_dns, parent_bg=BG).pack(side="left")

    up_status = ttk.Label(up_tab, textvariable=up_var, foreground=ACCENT,
                          font=("微软雅黑", 12, "bold"))
    up_status.pack(anchor="w", pady=(8, 14))
    btn(up_tab, "⟳ 立即自动扫描",
        command=lambda: threading.Thread(target=do_scan_up, daemon=True).start()
        ).pack(anchor="w")
    ttk.Label(up_tab, text="").pack(pady=6)
    frm = ttk.Frame(up_tab)
    frm.pack(anchor="w")
    host_var = tk.StringVar(value=RULES.get("upstream", {}).get("host") or "")
    port_var = tk.StringVar(value=str(RULES.get("upstream", {}).get("http_port") or ""))
    ttk.Label(frm, text="手动地址：").grid(row=0, column=0, padx=(0, 4))
    ttk.Entry(frm, textvariable=host_var, width=26).grid(row=0, column=1, padx=4)
    ttk.Label(frm, text="端口：").grid(row=0, column=2, padx=(8, 4))
    ttk.Entry(frm, textvariable=port_var, width=9).grid(row=0, column=3, padx=4)
    btn(frm, "固定", kind="warn", command=lambda: manual_upstream()
        ).grid(row=0, column=4, padx=(12, 8), pady=2)
    btn(frm, "恢复自动", kind="go", command=lambda: auto_upstream()
        ).grid(row=0, column=5, pady=2)

    # 上游代理认证（可选）：HTTP Basic / SOCKS5 用户名密码
    auth_row = ttk.Frame(up_tab)
    auth_row.pack(anchor="w", pady=(12, 0))
    auth_user_var = tk.StringVar(value=str(up_cfg().get("auth_user") or ""))
    auth_pass_var = tk.StringVar(value=str(up_cfg().get("auth_pass") or ""))

    def save_up_auth(*_a):
        u = up_cfg()
        nu, npw = auth_user_var.get().strip(), auth_pass_var.get()
        if nu == str(u.get("auth_user") or "") and npw == str(u.get("auth_pass") or ""):
            return
        u["auth_user"], u["auth_pass"] = nu, npw
        if u.get("mode") == "profile" and u.get("selected_profile"):
            for profile in upstream_profiles():
                if profile["id"] == u["selected_profile"]:
                    save_upstream_profile(profile["host"], profile["port"], profile["proto"],
                                          profile["name"], nu, npw)
                    break
            refresh_profile_combo()
        save_rules_quiet()
        log("上游代理账号已保存" if nu else "上游代理账号已清空（不使用认证）", "自动")

    ttk.Label(auth_row, text="上游账号：").pack(side="left")
    _eu = ttk.Entry(auth_row, textvariable=auth_user_var, width=15)
    _eu.pack(side="left", padx=(0, 10))
    ttk.Label(auth_row, text="密码：").pack(side="left")
    _ep = ttk.Entry(auth_row, textvariable=auth_pass_var, width=15, show="*")
    _ep.pack(side="left", padx=(0, 10))
    btn(auth_row, "保存账号", command=save_up_auth).pack(side="left")
    ttk.Label(auth_row, text="（上游需要认证时才填，HTTP / SOCKS5 都支持）",
              foreground=MUTED, font=("微软雅黑", 9)).pack(side="left", padx=(8, 0))
    for _w in (_eu, _ep):
        _w.bind("<FocusOut>", save_up_auth)
        _w.bind("<Return>", save_up_auth)

    # 多个局域网上游代理：扫描结果和手动添加的端点都保存在列表中。
    profile_row = ttk.Frame(up_tab)
    profile_row.pack(anchor="w", fill="x", pady=(10, 0))
    ttk.Label(profile_row, text="已保存的上游：").pack(side="left")
    profile_var = tk.StringVar(value="")
    profile_combo = ttk.Combobox(profile_row, textvariable=profile_var,
                                 state="readonly", width=38)
    profile_combo.pack(side="left", padx=(4, 8))

    def refresh_profile_combo():
        profiles = upstream_profiles()
        profile_combo["values"] = [p["name"] for p in profiles]
        selected = up_cfg().get("selected_profile")
        current = next((i for i, p in enumerate(profiles) if p["id"] == selected), -1)
        if current >= 0:
            profile_combo.current(current)
        elif profiles:
            profile_combo.set("请选择上游代理")
        else:
            profile_combo.set("暂无已保存代理")

    def on_profile_selected(_event=None):
        idx = profile_combo.current()
        profiles = upstream_profiles()
        if not 0 <= idx < len(profiles):
            return
        candidate = profiles[idx]
        if core_cfg().get("enabled"):
            messagebox.showwarning("暂不能切换", "多功能订阅当前独占上游。请先停用多功能订阅，再切换局域网上游。")
            refresh_profile_combo()
            return

        def verify_then_switch():
            ok, elapsed, detail = test_upstream_profile(candidate)
            def finish():
                if not ok:
                    log("上游切换验证失败：%s（%s）" % (candidate["name"], detail), "警告")
                    messagebox.showwarning("切换未执行", "%s 验证失败：%s\n当前上游保持不变。" % (candidate["name"], detail))
                    refresh_profile_combo()
                    return
                p = select_upstream_profile(candidate["id"])
                up_cfg()["enabled"] = True
                up_en_var.set(True)
                host_var.set(p["host"])
                port_var.set(str(p["port"]))
                auth_user_var.set(p["auth_user"])
                auth_pass_var.set(p["auth_pass"])
                save_rules()
                refresh_profile_combo()
                refresh_up()
                log("已切换上游：%s，隧道延迟 %d ms" % (p["name"], elapsed), "自动")
                messagebox.showinfo("切换成功", "%s 已通过真实隧道验证，延迟 %d ms。" % (p["name"], elapsed))
            root.after(0, finish)
        threading.Thread(target=verify_then_switch, daemon=True).start()

    def check_all_profiles():
        profiles = upstream_profiles()
        if not profiles:
            messagebox.showinfo("上游检测", "当前没有已保存的上游代理。")
            return
        health_var.set("正在检测 %d 个上游…" % len(profiles))
        def work():
            results = []
            for p in profiles:
                ok, elapsed, detail = test_upstream_profile(p)
                update_upstream_profile_health(p["id"], ok, elapsed, detail)
                results.append((p["name"], ok, elapsed, detail))
            ordered = upstream_health_summary()
            def finish():
                health_var.set("；".join(
                    "%s %s" % (p["name"],
                        ("可用 %d ms" % p["latency_ms"]) if p.get("health") == "ok"
                        else ("失败 %d 次" % p.get("failures", 0) if p.get("health") == "bad" else "未检测"))
                    for p in ordered[:6]))
                ok_count = sum(1 for _, ok, _, _ in results if ok)
                log("上游批量检测完成：%d/%d 可用；当前选择保持不变。" % (ok_count, len(results)),
                    "自动" if ok_count else "警告")
                messagebox.showinfo("上游检测完成", "%d/%d 个上游可建立真实隧道。当前上游未自动切换。" % (ok_count, len(results)))
            root.after(0, finish)
        threading.Thread(target=work, daemon=True).start()

    def test_selected_profile():
        idx = profile_combo.current()
        profiles = upstream_profiles()
        if not 0 <= idx < len(profiles):
            messagebox.showinfo("提示", "请先选择一个上游代理")
            return
        p = profiles[idx]
        def work():
            ok, elapsed, detail = test_upstream_profile(p)
            msg = "%s：%s（%d ms）%s" % (p["name"], "隧道可用" if ok else "测试失败", elapsed, "" if ok else "；" + detail)
            log("上游测试 " + msg, "自动" if ok else "警告")
            root.after(0, lambda: messagebox.showinfo("上游测试", msg))
        threading.Thread(target=work, daemon=True).start()

    def delete_selected_profile():
        idx = profile_combo.current()
        profiles = upstream_profiles()
        if not 0 <= idx < len(profiles):
            return
        p = profiles[idx]
        remove_upstream_profile(p["id"])
        save_rules()
        refresh_profile_combo()
        refresh_up()
        log("已从上游列表删除：%s" % p["name"], "自动")

    health_var = tk.StringVar(value="健康状态：尚未检测")
    health_row = ttk.Frame(up_tab)
    health_row.pack(anchor="w", fill="x", pady=(6, 0))
    ttk.Label(health_row, textvariable=health_var, foreground=MUTED,
              wraplength=680, justify="left").pack(side="left", fill="x", expand=True)
    profile_combo.bind("<<ComboboxSelected>>", on_profile_selected)
    btn(profile_row, "检测全部", command=check_all_profiles).pack(side="left", padx=(0, 6))
    btn(profile_row, "测试", command=test_selected_profile).pack(side="left", padx=(0, 6))
    btn(profile_row, "删除", kind="danger", command=delete_selected_profile).pack(side="left")
    refresh_profile_combo()

    # ---------- 日志 ----------
    log_tab = ttk.Frame(content, padding=12)
    _register_page(log_tab, "运行日志")
    log_tab.rowconfigure(0, weight=1)
    log_tab.columnconfigure(0, weight=1)
    log_box = ttk.Frame(log_tab, style="Card.TFrame")
    log_box.grid(row=0, column=0, sticky="nsew")
    log_box.rowconfigure(0, weight=1)
    log_box.columnconfigure(0, weight=1)
    logtext = tk.Text(log_box, bg="#0d1a2c", fg=FG, insertbackground=FG,
                      font=("Consolas", 10), wrap="none",
                      borderwidth=0, highlightthickness=0)
    logtext.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=6)
    lsb = ttk.Scrollbar(log_box, orient="vertical", command=logtext.yview)
    lsb.grid(row=0, column=1, sticky="ns", pady=6, padx=(0, 6))
    logtext.configure(yscrollcommand=lsb.set, state="disabled")
    logtext.tag_config("auto", foreground=ACCENT)
    logtext.tag_config("warn", foreground=AMBER)
    logtext.tag_config("error", foreground=RED)
    logtext.tag_config("direct", foreground=GREEN)
    logtext.tag_config("proxy", foreground=AMBER)
    lbtns = ttk.Frame(log_tab)
    lbtns.grid(row=1, column=0, sticky="ew", pady=(10, 4))
    btn(lbtns, "清空日志", kind="danger",
        command=lambda: clear_log()).pack(side="right")

    # ---------- 多功能订阅操作 ----------
    PROTO_REV = {"vmess": "VMess", "vless": "VLESS", "trojan": "Trojan",
                 "shadowsocks": "SS", "socks": "SOCKS5", "http": "HTTP"}
    PROTO_MAP = {v: k for k, v in PROTO_REV.items()}

    def set_node_state():
        c = core_cfg()
        if core_running():
            core_lamp.config(fg=GREEN)
            node_state_var.set(L("多功能订阅运行中"))
        elif c.get("enabled"):
            core_lamp.config(fg=AMBER)
            node_state_var.set(L("已开启，但内核没在跑"))
        else:
            core_lamp.config(fg=MUTED)
            node_state_var.set(L("多功能订阅未启用"))
        node_info_var.set(node_summary(c.get("node") or {}))

    def set_msg(text, ok=None):
        """卡片里的提示行：成功绿、失败红、进行中灰"""
        node_err_var.set(L(text))
        try:
            node_err_lbl.config(fg=GREEN if ok is True else (RED if ok is False else MUTED))
        except Exception:
            pass

    def paste_link():
        try:
            t = root.clipboard_get()
        except Exception:
            set_msg("剪贴板里没有文字", False)
            return
        t = (t or "").strip().split("\n")[0].strip()
        if t:
            link_var.set(t)
            set_msg("")
            if not core_running():
                node_info_var.set("已粘贴，点「解析」先看一眼节点信息")
        else:
            set_msg("剪贴板是空的", False)

    def fill_fields(n):
        proto_var.set(PROTO_REV.get(n.get("proto"), "VMess"))
        n_host.set(n.get("host") or "")
        n_port.set(str(n.get("port") or ""))
        n_id.set(n.get("id") or "")
        n_pass.set(n.get("pass") or "")
        n_path.set(n.get("path") or "")
        n_sni.set(n.get("sni") or "")
        net_var.set(n.get("net") or "tcp")
        tls_var.set(bool(n.get("tls")))

    def collect_manual():
        proto = PROTO_MAP.get(proto_var.get(), "vmess")
        try:
            port = int((n_port.get() or "0").strip())
        except Exception:
            port = 0
        n = _node_base(proto, "", n_host.get().strip(), port)
        n["id"] = n_id.get().strip()
        n["pass"] = n_pass.get().strip()
        n["net"] = net_var.get() or "tcp"
        n["path"] = n_path.get().strip()
        n["sni"] = n_sni.get().strip()
        n["tls"] = bool(tls_var.get())
        n["sec"] = "tls" if n["tls"] else "none"
        # 手动改字段时，保留解析出来的加密方式 / reality 等参数
        saved = core_cfg().get("node") or {}
        for k in ("method", "pbk", "sid", "spx", "fp", "flow", "scy",
                  "aid", "type", "service", "alpn", "remark"):
            if saved.get(k) and not n.get(k):
                n[k] = saved[k]
        return n

    def _check_node(node):
        """校验节点字段，返错误文案；没问题返回 None"""
        if not node.get("host"):
            return "请在链接框粘贴节点链接，或手动填服务器地址"
        if not node.get("port"):
            return "端口还没填"
        if node.get("proto") in ("vmess", "vless") and not node.get("id"):
            return "VMess / VLESS 必须填 ID（UUID）"
        if node.get("proto") in ("trojan", "shadowsocks") and not node.get("pass"):
            return "Trojan / SS 必须填密码"
        return None

    def on_parse():
        """只解析：链接/订阅 → 填进下面的表单里给人看，不启动内核、不启用"""
        raw = link_var.get().strip()
        if not raw:
            set_msg("先在①里粘贴节点链接或订阅地址，再点「解析」", False)
            return
        if is_sub_url(raw):
            on_subscribe(raw)
            return
        try:
            node = parse_share_link(raw)
        except Exception as e:
            set_msg(str(e), False)
            log("节点链接解析失败：%s" % e, "错误")
            return
        err = _check_node(node)
        if err:
            set_msg("解析出来的内容不完整：" + err, False)
            return
        fill_fields(node)
        c = core_cfg()
        c["node"] = node          # 存着下次打开回填；但不动 enabled，也不启动内核
        c["link"] = raw
        save_rules()
        hist_push("link", raw, node_summary(node))
        node_info_var.set(node_summary(node))
        set_node_state()
        refresh_up()
        set_msg("已解析：%s。%s" % (node_summary(node),
                                    "内核还在跑旧节点，点「启用多功能订阅」才会切换"
                                    if core_running() else "确认没问题再点「启用多功能订阅」"), True)
        log("已解析节点：%s（只解析，未启用）" % node_summary(node), "自动")

    def on_enable():
        """真正启用：以表单里当前看到的值（也就是解析结果）为准"""
        raw = link_var.get().strip()
        node = collect_manual()
        if not node.get("host") and raw:
            if is_sub_url(raw):
                set_msg("订阅要先点「订阅节点」或「解析」选一个节点，再点「启用多功能订阅」", False)
                return
            try:
                node = parse_share_link(raw)
            except Exception as e:
                set_msg(str(e), False)
                log("节点链接解析失败：%s" % e, "错误")
                return
            fill_fields(node)
        err = _check_node(node)
        if err:
            set_msg(err, False)
            return
        # 与看护线程自动换节点共用 _NODE_SWITCH_LOCK：拿不到说明正在切换/测试，提示后跳过，不排队
        if not _NODE_SWITCH_LOCK.acquire(blocking=False):
            set_msg("正在切换或测试节点，请稍后再点「启用多功能订阅」", False)
            return
        try:
            c = core_cfg()
            c["node"] = node
            c["enabled"] = True
            if raw and not is_sub_url(raw):
                c["link"] = raw          # 存下链接，下次打开直接回填
                hist_push("link", raw, node_summary(node))
            save_rules()
            node_info_var.set(node_summary(node))
            set_msg("正在启动内核…")
            threading.Thread(target=lambda: _enable_thread(node), daemon=True).start()
        except Exception:
            _NODE_SWITCH_LOCK.release()
            raise

    def on_pick_sub():
        """打开「选择订阅节点」页：优先用本地缓存的节点池（秒开，不联网）；
        缓存为空或换了新订阅地址时才联网拉取。页内「⬇ 更新订阅」可随时拉最新。"""
        raw = link_var.get().strip()
        c = core_cfg()
        saved = str(c.get("sub_url") or "").strip()
        url = raw if is_sub_url(raw) else (saved if is_sub_url(saved) else "")
        if not url:
            for kind, hu, _lb in hist_items():
                if kind == "sub" and is_sub_url(hu):
                    url = hu
                    break
        if not url:
            set_msg("还没记住订阅地址：先把机场订阅地址粘到①里点一次「解析」，"
                    "以后直接点「订阅节点」就能挑节点", False)
            return
        if raw != url:
            link_var.set(url)
        pool = pool_nodes()
        cache_url = str(c.get("pool_url") or c.get("sub_url") or "").strip()
        if pool and (not cache_url or cache_url == url):
            ts = int(c.get("last_fetch") or 0)
            when = time.strftime("%m-%d %H:%M", time.localtime(ts)) if ts else "未知时间"
            log("用本地缓存的订阅节点打开列表：%d 个（上次更新 %s）" % (len(pool), when), "自动")
            _sub_pick_show(url, pool, note="本地缓存 · 上次更新 %s" % when)
            return
        log("本地还没有这份订阅的缓存，拉取订阅：%s" % _sub_name(url), "自动")
        on_subscribe(url)

    def on_subscribe(url):
        """拉订阅 → 选一个节点 → 只填进表单，不启动内核"""
        set_msg("正在拉取订阅…")
        log("正在拉取订阅：%s" % _sub_name(url), "自动")

        def work():
            try:
                text = fetch_subscription(url)
            except Exception as e:
                err_text = str(e).replace(url, _sub_name(url))
                root.after(0, lambda err=err_text: _sub_fail("订阅拉取失败：%s" % err))
                return
            try:
                nodes = parse_subscription(text)
            except Exception as e:
                err_text = str(e)
                root.after(0, lambda err=err_text: _sub_fail("订阅内容解析失败：%s" % err))
                return
            root.after(0, lambda: _sub_ready(url, nodes, text))

        threading.Thread(target=work, daemon=True).start()

    def _sub_fail(msg):
        set_msg(msg, False)
        log(msg, "错误")

    def _sub_apply_node(url, nodes, i):
        """在节点选择页选定节点后：回到多功能订阅页，回填表单并保存"""
        node = nodes[i]
        fill_fields(node)
        # 输入框只显示订阅总地址：选中节点后不要把框里换成单节点链接，
        # 下次点「解析」还能继续从这份订阅的节点里挑
        link_var.set(url)
        c = core_cfg()
        c["node"] = node
        c["link"] = url           # 框里显示的就是订阅地址，下次打开原样回填
        c["sub_url"] = url        # 订阅地址也留着（定时刷新 / 自动换节点用）
        # 整份订阅的节点都存进池子：以后节点挂了能自动换，也能随时从历史里挑
        pool_set(nodes, keep_current=(node.get("host"), int(node.get("port") or 0)))
        c["pool_url"] = url
        hist_push("sub", url, _sub_name(url), len(nodes))
        save_rules()
        node_info_var.set(node_summary(node))
        set_node_state()
        refresh_up()
        set_msg("已解析订阅：共 %d 个节点，当前选中「%s」。%s"
                % (len(nodes), node_summary(node),
                   "内核还在跑旧节点，点「启用多功能订阅」才会切换"
                   if core_running() else "点「启用多功能订阅」才会连上"), True)
        log("已解析订阅节点：%s（订阅共 %d 个节点，已存进节点池；输入框保留订阅地址，只解析未启用）"
            % (node_summary(node), len(nodes)), "自动")

    def _sub_ready(url, nodes, text):
        if not nodes:
            if "proxies:" in text or "outbounds:" in text:
                _sub_fail("这个订阅返回的是 Clash / sing-box 配置，不是分享链接。"
                          "把订阅链接的格式改成「通用 / v2rayN」再试")
            else:
                _sub_fail("订阅里没解析出节点，内容可能不是分享链接格式")
            return
        log("订阅里解析出 %d 个节点，已存到本地节点池" % len(nodes), "自动")
        pool_set(nodes, keep_current=_current_key())
        try:
            core_cfg()["pool_url"] = url
            save_rules_quiet()
        except Exception:
            pass
        _sub_pick_show(url, nodes, note="刚从订阅拉取，已存到本地")

    def _enable_thread(node):
        # 调用方 on_enable 已持有 _NODE_SWITCH_LOCK；内核启动结束后释放，期间看护线程自动换节点会跳过
        try:
            ok = start_core(node)
        finally:
            try:
                _NODE_SWITCH_LOCK.release()
            except RuntimeError:
                pass
        root.after(0, lambda: _enable_done(ok))

    def _enable_done(ok):
        set_node_state()
        refresh_up()
        if ok:
            set_msg("")
            log("多功能订阅已接管：需要走代理的流量都从这个节点出去", "自动")
        else:
            msg = CORE_ERR or "节点启动失败"
            set_msg(msg + "（可以再点一次「启用多功能订阅」重试）", False)

    def on_disable():
        if not _NODE_SWITCH_LOCK.acquire(blocking=False):
            set_msg("正在切换或测试节点，请稍后再停用", False)
            return
        try:
            c = core_cfg()
            c["enabled"] = False
            stop_core()
            save_rules()
            set_node_state()
            refresh_up()
            set_msg("")
            log("多功能订阅已停用，当前出口：%s" % upstream_text(), "自动")
        finally:
            _NODE_SWITCH_LOCK.release()

    def on_test():
        if not core_running():
            set_msg("先点「启用多功能订阅」，再测试", False)
            return
        set_msg("正在测试节点连接…")
        port = int(core_cfg().get("http_port") or CORE_HTTP_PORT)

        def run():
            ok, msg = test_core(port)
            root.after(0, lambda: set_msg(msg, ok))

        threading.Thread(target=run, daemon=True).start()

    # ---------- 历史记录 / 订阅刷新 ----------
    def on_history():
        items = hist_items()
        if not items:
            set_msg("还没有历史记录。成功用过的订阅地址和节点链接都会自动存下来", False)
            return
        labels = ["%02d. %s" % (i + 1, x[2]) for i, x in enumerate(items)]
        i = choose_node("历史记录", labels,
                        sub="双击任意一条，重新拉取并解析（只填进表单，不会自动启用）")
        if i is None:
            return
        kind, url, _label = items[i]
        log("从历史记录里选择了订阅：%s" % _sub_name(url), "自动")
        if kind == "sub":
            link_var.set(url)
            on_subscribe(url)
        else:
            link_var.set(url)
            on_parse()

    def on_refresh_sub():
        c = core_cfg()
        if not c.get("sub_url"):
            set_msg("还没用过订阅。把机场订阅地址粘到上面点「解析」，就会记住", False)
            return
        set_msg("正在刷新订阅…")

        def work():
            n = refresh_subscription()

            def done():
                if n:
                    set_msg("订阅已刷新：%d 个节点（当前使用的节点不变）。想换节点点「历史记录」" % n, True)
                else:
                    set_msg("刷新失败，看运行日志里的原因", False)
                set_node_state()
                refresh_up()

            root.after(0, done)

        threading.Thread(target=work, daemon=True).start()

    # ---------- 操作 ----------
    def refresh_up():
        c = core_cfg()
        up_var.set(L("当前出口：") + upstream_text())
        try:
            if c.get("enabled"):
                up_excl_var.set(L("多功能订阅正在独占，上游开关暂时不生效"))
            elif not up_cfg().get("enabled", True):
                up_excl_var.set(L("上游已关闭"))
            else:
                up_excl_var.set("")
        except Exception:
            pass

    def refresh_procs():
        for item in tree.get_children():
            tree.delete(item)
        keyword = search_var.get().strip().lower()
        items = list_processes()
        shown = set()
        for name, pid in items:
            key = name.lower()
            if key in shown:
                continue
            shown.add(key)
            if keyword and keyword not in key:
                continue
            rule = RULES.get("process_rules", {}).get(name,
                   RULES.get("process_rules", {}).get(key, ""))
            tree.insert("", "end", values=(name, pid, action_cn(rule)))
        for key, action in RULES.get("process_rules", {}).items():
            if key in shown:
                continue
            if keyword and keyword not in key:
                continue
            tree.insert("", "end", values=(key, "—", action_cn(action)))

    search_var.trace_add("write", lambda *a: refresh_procs())

    def save_rules():
        BACKUP_DIR.mkdir(exist_ok=True)
        if RULES_PATH.exists():
            shutil.copy2(str(RULES_PATH), str(BACKUP_DIR / ("rules_%s.json" % time.strftime("%Y%m%d_%H%M%S"))))
            _prune_backups()
        _write_rules_atomic()
        RULES_ENGINE.reload(RULES)

    def set_proc_rule(action):
        sel = tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先在列表里点选一个进程")
            return
        for sid in sel:
            name = tree.item(sid, "values")[0]
            if name == "—":
                continue
            if action:
                RULES.setdefault("process_rules", {})[name] = action
            else:
                RULES.get("process_rules", {}).pop(name, None)
                RULES.get("process_rules", {}).pop(name.lower(), None)
        save_rules()
        refresh_procs()
        log("已更新 %d 个进程的处理方式，立即生效" % len(sel), "自动")

    def _center(dlg):
        dlg.update_idletasks()
        w, h = dlg.winfo_width(), dlg.winfo_height()
        dlg.geometry("+%d+%d" % (root.winfo_rootx() + (root.winfo_width() - w) // 2,
                                 root.winfo_rooty() + (root.winfo_height() - h) // 3))
        dlg.grab_set()
        dlg.focus_force()

    def ask_text(title, hint, example=""):
        """深色中文输入框"""
        dlg = tk.Toplevel(root)
        dlg.title(title)
        dlg.configure(bg=BG)
        dlg.resizable(False, False)
        dlg.transient(root)
        res = {"v": None}

        tk.Label(dlg, text=title, bg=BG, fg=FG,
                 font=("微软雅黑", 12, "bold")).pack(padx=34, pady=(24, 4))
        tk.Label(dlg, text=hint, bg=BG, fg=MUTED,
                 font=("微软雅黑", 9)).pack(padx=34, pady=(0, 12))

        var = tk.StringVar()
        ent = tk.Entry(dlg, textvariable=var, width=36, bg="#0d1a2c", fg=FG,
                       insertbackground=FG, relief="flat",
                       font=("微软雅黑", 10), highlightthickness=1,
                       highlightbackground="#2b3d5c", highlightcolor=ACCENT)
        ent.pack(padx=34, fill="x", ipady=6)

        if example:
            tk.Label(dlg, text="例如：" + example, bg=BG, fg=MUTED,
                     font=("微软雅黑", 9)).pack(padx=34, pady=(6, 0), anchor="w")

        row = tk.Frame(dlg, bg=BG)
        row.pack(padx=28, pady=(18, 24))

        def ok(_=None):
            v = var.get().strip()
            if v:
                res["v"] = v
                dlg.destroy()

        def cancel():
            res["v"] = None
            dlg.destroy()

        btn(row, "确定", kind="go", command=ok).pack(side="left", padx=6)
        btn(row, "取消", command=cancel).pack(side="left", padx=6)
        ent.bind("<Return>", ok)
        dlg.bind("<Escape>", lambda e: cancel())
        tr_tree(dlg)
        _center(dlg)
        ent.focus_set()
        root.wait_window(dlg)
        return res["v"]

    def choose_action(what):
        """深色中文选择框：走代理 / 走直连 / 取消"""
        dlg = tk.Toplevel(root)
        dlg.title("选择处理方式")
        dlg.configure(bg=BG)
        dlg.resizable(False, False)
        dlg.transient(root)
        picked = {"v": None}

        tk.Label(dlg, text="这个要往哪边走？", bg=BG, fg=FG,
                 font=("微软雅黑", 12, "bold")).pack(padx=34, pady=(24, 4))
        tk.Label(dlg, text=what, bg=BG, fg=ACCENT,
                 font=("微软雅黑", 10)).pack(padx=34, pady=(0, 10))
        tk.Label(dlg, text="走代理 = 交给你的代理软件        走直连 = 不经过代理",
                 bg=BG, fg=MUTED, font=("微软雅黑", 9)).pack(padx=34, pady=(0, 18))

        row = tk.Frame(dlg, bg=BG)
        row.pack(padx=26, pady=(0, 24))

        def pick(v):
            picked["v"] = v
            dlg.destroy()

        btn(row, "走代理", kind="warn", command=lambda: pick("proxy")).pack(side="left", padx=6)
        btn(row, "走直连", kind="go", command=lambda: pick("direct")).pack(side="left", padx=6)
        btn(row, "取消", command=lambda: pick(None)).pack(side="left", padx=6)

        dlg.bind("<Escape>", lambda e: pick(None))
        tr_tree(dlg)
        _center(dlg)
        root.wait_window(dlg)
        return picked["v"]

    # ---------- 订阅节点选择（内嵌页，不弹独立窗口） ----------
    SP = {"built": False, "frame": None, "tree": None, "gen": 0, "url": "",
          "nodes": [], "q": None, "results": [], "received": 0,
          "done": False, "best": None, "manual": False, "closed": True,
          "after": None, "info": None, "stat_var": None, "stat_lbl": None}

    def _sub_pick_remark(n):
        return (n.get("remark") or "").strip() or ("%s:%s" % (n.get("host"), n.get("port")))

    def _sub_pick_row_vals(i, delay, status):
        n = SP["nodes"][i]
        return ("%02d" % (i + 1), _sub_pick_remark(n), str(n.get("proto") or "?").upper(),
                str(n.get("host") or ""), str(n.get("port") or ""), delay, status)

    def _sub_pick_build():
        """第一次打开时创建内嵌的「选择订阅节点」页面（覆盖多功能订阅页，不弹窗）"""
        if SP.get("built"):
            return
        SP["built"] = True
        frame = tk.Frame(node_tab, bg=BG)
        SP["frame"] = frame
        inner = tk.Frame(frame, bg=BG)
        inner.pack(fill="both", expand=True, padx=16, pady=10)
        inner.columnconfigure(0, weight=1)
        inner.rowconfigure(2, weight=1)

        top = tk.Frame(inner, bg=BG)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        btn(top, "← 返回节点设置", command=lambda: _sub_pick_cancel()).pack(side="left")
        tk.Label(top, text="选择订阅节点", bg=BG, fg=ACCENT,
                 font=("微软雅黑", 13, "bold")).pack(side="left", padx=14)
        SP["info"] = tk.StringVar(value="")
        tk.Label(top, textvariable=SP["info"], bg=BG, fg=FG,
                 font=("微软雅黑", 10)).pack(side="left")

        tk.Label(inner,
                 text="打开后自动测试每个节点的真实连接延迟（经内核实际访问网页，不只是 ping 服务器），"
                      "测完会自动选中最快且可用的节点；也可以自己点一行，再按「用这个」或双击确认。",
                 bg=BG, fg=MUTED, font=("微软雅黑", 9), justify="left",
                 wraplength=820).grid(row=1, column=0, sticky="w", pady=(0, 8))

        box = tk.Frame(inner, bg=CARD, highlightthickness=1, highlightbackground="#2b3d5c")
        box.grid(row=2, column=0, sticky="nsew")
        box.rowconfigure(0, weight=1)
        box.columnconfigure(0, weight=1)
        cols = ("idx", "name", "proto", "server", "port", "delay", "status")
        heads = (("#", 46), ("节点名称", 240), ("协议", 74), ("服务器", 190),
                 ("端口", 64), ("延迟", 96), ("状态", 160))
        tree = ttk.Treeview(box, columns=cols, show="headings", selectmode="browse")
        for c, (h, w) in zip(cols, heads):
            tree.heading(c, text=h)
            tree.column(c, width=w, anchor="w" if c in ("name", "server", "status") else "center",
                        stretch=(c in ("name", "server", "status")))
        sb = ttk.Scrollbar(box, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.grid(row=0, column=0, sticky="nsew", padx=(4, 0), pady=4)
        sb.grid(row=0, column=1, sticky="ns", pady=4, padx=(0, 4))
        tree.tag_configure("ok", foreground=GREEN)
        tree.tag_configure("best", foreground="#7ef0c0")
        tree.tag_configure("bad", foreground=RED)
        tree.tag_configure("testing", foreground=AMBER)
        tree.bind("<ButtonRelease-1>", lambda e: SP.__setitem__("manual", True))
        tree.bind("<KeyRelease-Up>", lambda e: SP.__setitem__("manual", True))
        tree.bind("<KeyRelease-Down>", lambda e: SP.__setitem__("manual", True))
        tree.bind("<Double-Button-1>", lambda e: _sub_pick_dbl(e))
        SP["tree"] = tree

        stat_var = tk.StringVar(value="准备测速…")
        stat_lbl = tk.Label(inner, textvariable=stat_var, bg=BG, fg=MUTED,
                            font=("微软雅黑", 9), justify="left", anchor="w",
                            wraplength=820)
        stat_lbl.grid(row=3, column=0, sticky="w", pady=(10, 6))
        SP["stat_var"] = stat_var
        SP["stat_lbl"] = stat_lbl

        foot = tk.Frame(inner, bg=BG)
        foot.grid(row=4, column=0, sticky="ew", pady=(0, 4))
        btn(foot, "⟳ 重新测速", command=lambda: _sub_pick_start()).pack(side="left")
        btn(foot, "⚡ 自动选最快", command=lambda: _sub_pick_auto()).pack(side="left", padx=8)
        btn(foot, "⬇ 更新订阅", command=lambda: _sub_pick_refresh()).pack(side="left")
        btn(foot, "用这个", kind="go", command=lambda: _sub_pick_take()).pack(side="right")
        btn(foot, "✓ 自动用最快的", kind="go", command=lambda: _sub_pick_auto_take()).pack(side="right", padx=8)
        btn(foot, "取消", command=lambda: _sub_pick_cancel()).pack(side="right")
        SP["foot"] = foot

    def _sub_pick_hide():
        frame = SP.get("frame")
        if frame is not None:
            try:
                frame.place_forget()
            except Exception:
                pass
        SP["closed"] = True
        SP["gen"] += 1
        SP["q"] = None
        SP["auto_take"] = False
        aft = SP.get("after")
        if aft is not None:
            try:
                root.after_cancel(aft)
            except Exception:
                pass
            SP["after"] = None

    def _sub_pick_cancel():
        _sub_pick_hide()
        set_msg("已取消")

    def _sub_pick_paint(i, ok, ms, msg, kind, best=False):
        tree = SP.get("tree")
        if tree is None or not tree.exists(str(i)):
            return
        iid = str(i)
        vals = list(tree.item(iid, "values"))
        if ok:
            vals[5] = ("%d ms" % ms) if ms < 1000 else ("%.2f s" % (ms / 1000.0))
            st = "可用" if kind == "real" else "可用（TCP）"
            if best:
                st += " · ★最快"
            vals[6] = st
            tree.item(iid, values=vals, tags=("best",) if best else ("ok",))
        else:
            vals[5] = "—"
            vals[6] = (msg or "不可用")[:18]
            tree.item(iid, values=vals, tags=("bad",))

    def _sub_pick_start():
        tree = SP.get("tree")
        if tree is None or SP.get("closed"):
            return
        nodes = list(SP.get("nodes") or [])
        if not nodes:
            return
        SP["gen"] += 1
        gen = SP["gen"]
        SP["results"] = [None] * len(nodes)
        SP["received"] = 0
        SP["done"] = False
        SP["best"] = None
        SP["manual"] = False
        SP["auto_take"] = False
        sel = tree.selection()
        if sel:
            tree.selection_remove(sel)
        for i in range(len(nodes)):
            iid = str(i)
            if tree.exists(iid):
                tree.item(iid, values=_sub_pick_row_vals(i, "…", "测速中"), tags=("testing",))
        SP["stat_lbl"].configure(fg=AMBER)
        SP["stat_var"].set("正在自动测速：%d 个节点并发做真实连接测试（每个节点最多等几秒）…"
                           % len(nodes))
        q = queue.Queue()
        SP["q"] = q

        def on_res(i, ok, ms, msg, kind):
            q.put((gen, i, ok, ms, msg, kind))

        def runner():
            try:
                test_nodes_real_latency(nodes, timeout=5.0, workers=4, on_result=on_res)
            finally:
                q.put((gen, -1, False, None, "", "done"))

        threading.Thread(target=runner, daemon=True).start()
        if SP.get("after") is None:
            SP["after"] = root.after(80, _sub_pick_poll)

    def _sub_pick_finish(gen):
        if gen != SP["gen"] or SP["done"]:
            return
        SP["done"] = True
        nodes = SP["nodes"]
        res = SP["results"]
        usable = [(i, r[1]) for i, r in enumerate(res)
                  if r and r[0] and r[1] is not None]
        if not usable:
            SP["auto_take"] = False
            SP["stat_lbl"].configure(fg=RED)
            SP["stat_var"].set("测速完成：%d 个节点都没测通（可能节点都失效或当前网络受限）。"
                               "可以点「⬇ 更新订阅」拉最新列表，或点「⟳ 重新测速」再试。" % len(nodes))
            return
        usable.sort(key=lambda x: x[1])
        bi, bms = usable[0]
        SP["best"] = bi
        rb = res[bi]
        _sub_pick_paint(bi, rb[0], rb[1], rb[2], rb[3], best=True)
        tree = SP["tree"]
        if SP.get("auto_take"):
            SP["auto_take"] = False
            SP["manual"] = False
            tree.selection_set(str(bi))
            tree.see(str(bi))
            _sub_pick_take()
            return
        if not SP["manual"]:
            tree.selection_set(str(bi))
            tree.see(str(bi))
        kind_note = ("" if any(r and r[3] == "real" for r in res)
                     else "（没找到 xray.exe，只测了服务器 TCP 延迟）")
        if SP["manual"]:
            SP["stat_lbl"].configure(fg=GREEN)
            SP["stat_var"].set("测速完成：%d 个可用 / 共 %d 个，最快是「%s」（%d ms）%s。"
                               "已保留你手动选中的节点，按「用这个」确认。"
                               % (len(usable), len(nodes), _sub_pick_remark(nodes[bi]),
                                  bms, kind_note))
        else:
            SP["stat_lbl"].configure(fg=GREEN)
            SP["stat_var"].set("测速完成：%d 个可用 / 共 %d 个，已自动选中可用的最快节点"
                               "「%s」（%d ms）%s。按「用这个」或双击确认。"
                               % (len(usable), len(nodes), _sub_pick_remark(nodes[bi]),
                                  bms, kind_note))

    def _sub_pick_poll():
        SP["after"] = None
        if SP.get("closed"):
            return
        q = SP.get("q")
        if q is not None:
            try:
                while True:
                    gen, i, ok, ms, msg, kind = q.get_nowait()
                    if gen != SP["gen"]:
                        continue
                    if kind == "done" or i < 0:
                        _sub_pick_finish(gen)
                    else:
                        SP["results"][i] = (ok, ms, msg, kind)
                        SP["received"] += 1
                        _sub_pick_paint(i, ok, ms, msg, kind)
                        if not SP["done"] and SP["received"] < len(SP["nodes"]):
                            n_ok = sum(1 for r in SP["results"] if r and r[0])
                            SP["stat_var"].set("正在自动测速：%d / %d 完成（已发现 %d 个可用）…"
                                               % (SP["received"], len(SP["nodes"]), n_ok))
            except queue.Empty:
                pass
        if not SP.get("closed"):
            SP["after"] = root.after(80, _sub_pick_poll)

    def _sub_pick_auto():
        tree = SP.get("tree")
        if tree is None:
            return
        if SP["best"] is not None:
            bi = SP["best"]
            SP["manual"] = False
            tree.selection_set(str(bi))
            tree.see(str(bi))
            SP["stat_lbl"].configure(fg=GREEN)
            SP["stat_var"].set("已选中最快可用节点「%s」（%d ms），按「用这个」确认。"
                               % (_sub_pick_remark(SP["nodes"][bi]), SP["results"][bi][1]))
        elif SP["done"]:
            SP["stat_lbl"].configure(fg=RED)
            SP["stat_var"].set("这次没有测到可用节点，可以点「重新测速」再试一次")
        else:
            SP["manual"] = False
            SP["stat_lbl"].configure(fg=AMBER)
            SP["stat_var"].set("还在测速…测完会自动选中可用的最快节点")

    def _sub_pick_auto_take():
        """自动用最快的可用节点：测完直接选中并确认（不用再点「用这个」）"""
        if SP.get("done"):
            bi = SP.get("best")
            if bi is None:
                SP["stat_lbl"].configure(fg=RED)
                SP["stat_var"].set("这次没有可用的节点：可以点「⬇ 更新订阅」拉最新列表，或「⟳ 重新测速」再试")
                return
            SP["auto_take"] = False
            SP["manual"] = False
            tree = SP.get("tree")
            if tree is not None and tree.exists(str(bi)):
                tree.selection_set(str(bi))
                tree.see(str(bi))
            _sub_pick_take()
            return
        SP["auto_take"] = True
        SP["stat_lbl"].configure(fg=AMBER)
        SP["stat_var"].set("好，测速完成后会自动用最快且可用的节点，稍等…")

    def _sub_pick_refresh():
        """在选节点页里点「更新订阅」：联网重新拉一份订阅，存到本地节点池后刷新列表"""
        url = SP.get("url") or ""
        if not is_sub_url(url):
            return
        SP["stat_lbl"].configure(fg=AMBER)
        SP["stat_var"].set("正在拉取最新订阅…")
        log("正在拉取最新订阅：%s" % _sub_name(url), "自动")

        def work():
            try:
                text = fetch_subscription(url)
                nodes = parse_subscription(text)
            except Exception as e:
                err_text = str(e).replace(url, _sub_name(url))
                root.after(0, lambda err=err_text: _sub_pick_refresh_fail("更新订阅失败：%s" % err))
                return
            if not nodes:
                root.after(0, lambda: _sub_pick_refresh_fail("更新订阅失败：订阅里没解析出节点"))
                return

            def done():
                pool_set(nodes, keep_current=_current_key())
                hist_push("sub", url, _sub_name(url), len(nodes))
                log("订阅已更新：%d 个节点（已存到本地节点池）" % len(nodes), "自动")
                if SP.get("closed"):
                    set_msg("订阅已更新：%d 个节点（已存到本地）" % len(nodes), True)
                    return
                _sub_pick_show(url, nodes, note="刚更新")

            root.after(0, done)

        threading.Thread(target=work, daemon=True).start()

    def _sub_pick_refresh_fail(msg):
        log(msg, "错误")
        if SP.get("closed"):
            set_msg(msg, False)
            return
        SP["stat_lbl"].configure(fg=RED)
        SP["stat_var"].set(msg)

    def _sub_pick_take():
        tree = SP.get("tree")
        sel = tree.selection() if tree is not None else ()
        if not sel:
            SP["stat_lbl"].configure(fg=AMBER)
            SP["stat_var"].set("还没有选中节点：等测速完成会自动选中可用的最快节点，或先点一行。")
            return
        i = int(sel[0])
        url = SP["url"]
        nodes = list(SP["nodes"])
        _sub_pick_hide()
        _sub_apply_node(url, nodes, i)

    def _sub_pick_dbl(e):
        tree = SP.get("tree")
        iid = tree.identify_row(e.y) if tree is not None else ""
        if iid:
            tree.selection_set(iid)
            SP["manual"] = True
            _sub_pick_take()

    def _sub_pick_show(url, nodes, note=""):
        _sub_pick_build()
        SP["url"] = url
        SP["nodes"] = list(nodes)
        SP["closed"] = False
        SP["done"] = False
        SP["best"] = None
        SP["manual"] = False
        SP["auto_take"] = False
        SP["info"].set("订阅：%s  ·  共 %d 个节点%s"
                       % (_sub_name(url), len(nodes), ("  ·  " + note) if note else ""))
        tree = SP["tree"]
        tree.delete(*tree.get_children())
        for i in range(len(nodes)):
            tree.insert("", "end", iid=str(i),
                        values=_sub_pick_row_vals(i, "…", "等待测速"),
                        tags=("testing",))
        frame = SP["frame"]
        frame.place(relx=0, rely=0, relwidth=1, relheight=1)
        frame.lift()
        if SP.get("after") is None:
            SP["after"] = root.after(80, _sub_pick_poll)
        _sub_pick_start()

    PICK_CTL["hide"] = _sub_pick_hide
    PICK_CTL["owner"] = node_tab

    def choose_node(title, labels, sub=None):
        """深色列表弹窗：从订阅里挑节点、或从历史记录里挑一条"""
        dlg = tk.Toplevel(root)
        dlg.title(title)
        dlg.configure(bg=BG)
        dlg.transient(root)
        picked = {"i": None}

        tk.Label(dlg, text=title, bg=BG, fg=FG,
                 font=("微软雅黑", 12, "bold")).pack(padx=24, pady=(18, 2))
        tk.Label(dlg, text=(sub or "共 %d 个节点，选中后点「用这个」" % len(labels)),
                 bg=BG, fg=MUTED, font=("微软雅黑", 9)).pack(padx=24, pady=(0, 10))

        box = tk.Frame(dlg, bg=BG)
        box.pack(padx=20, fill="both", expand=True)
        lb = tk.Listbox(box, bg="#0d1a2c", fg=FG, selectbackground=ACCENT,
                        selectforeground="#06101d", activestyle="none",
                        font=("Consolas", 10), relief="flat",
                        highlightthickness=1, highlightbackground="#2b3d5c",
                        height=min(14, max(4, len(labels))), width=64)
        sb = ttk.Scrollbar(box, orient="vertical", command=lb.yview)
        lb.configure(yscrollcommand=sb.set)
        lb.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for s in labels:
            lb.insert("end", s)
        if labels:
            lb.selection_set(0)

        def take():
            sel = lb.curselection()
            if sel:
                picked["i"] = int(sel[0])
            dlg.destroy()

        row = tk.Frame(dlg, bg=BG)
        row.pack(padx=20, pady=14, fill="x")
        btn(row, "用这个", kind="go", command=take).pack(side="right")
        btn(row, "取消", command=dlg.destroy).pack(side="right", padx=8)
        lb.bind("<Double-Button-1>", lambda e: take())
        dlg.bind("<Return>", lambda e: take())
        dlg.bind("<Escape>", lambda e: dlg.destroy())
        tr_tree(dlg)
        _center(dlg)
        root.wait_window(dlg)
        return picked["i"]

    def open_health_dialog():
        """一键体检弹窗：后台跑检查，回来后逐行点亮"""
        dlg = tk.Toplevel(root)
        dlg.title("一键体检")
        dlg.configure(bg=BG)
        dlg.transient(root)
        dlg.resizable(False, False)
        tk.Label(dlg, text="一键体检", bg=BG, fg=ACCENT,
                 font=("微软雅黑", 13, "bold")).pack(anchor="w", padx=24, pady=(18, 2))
        tip_var = tk.StringVar(value=L("正在检查，网络项大概需要几秒…"))
        tk.Label(dlg, textvariable=tip_var, bg=BG, fg=MUTED,
                 font=("微软雅黑", 9)).pack(anchor="w", padx=24, pady=(0, 10))
        body = tk.Frame(dlg, bg=CARD, highlightthickness=1, highlightbackground="#2b3d5c")
        body.pack(fill="both", expand=True, padx=20)
        body.columnconfigure(2, weight=1)
        rows = []
        for i in range(9):
            lamp = tk.Label(body, text="…", bg=CARD, fg=MUTED, font=("微软雅黑", 10, "bold"), width=3)
            lamp.grid(row=i, column=0, padx=(10, 2), pady=5, sticky="nw")
            nm = tk.Label(body, text="", bg=CARD, fg=FG, font=("微软雅黑", 10, "bold"),
                          anchor="w", width=14)
            nm.grid(row=i, column=1, padx=(0, 8), pady=5, sticky="w")
            dt = tk.Label(body, text="", bg=CARD, fg=MUTED, font=("微软雅黑", 9),
                          anchor="w", justify="left", wraplength=520)
            dt.grid(row=i, column=2, padx=(0, 14), pady=5, sticky="w")
            rows.append((lamp, nm, dt))
        COLORS = {"ok": GREEN, "warn": AMBER, "bad": RED, "info": ACCENT}
        ICONS = {"ok": "●", "warn": "▲", "bad": "✕", "info": "●"}
        st = {"busy": False, "round": 0}

        def render(rid, res):
            if rid != st["round"] or not dlg.winfo_exists():
                return
            st["busy"] = False
            okc = sum(1 for _, x, _ in res if x == "ok")
            bad = [n for n, x, _ in res if x == "bad"]
            warn = [n for n, x, _ in res if x == "warn"]
            for i, (lamp, nm, dt) in enumerate(rows):
                if i < len(res):
                    name, status, detail = res[i]
                    lamp.configure(text=ICONS.get(status, "●"), fg=COLORS.get(status, MUTED))
                    nm.configure(text=name)
                    dt.configure(text=detail, fg=FG if status == "ok" else COLORS.get(status, MUTED))
                else:
                    lamp.configure(text="")
                    nm.configure(text="")
                    dt.configure(text="")
            tip_var.set(L("体检完成：%d 项正常，%d 项警告，%d 项异常") % (okc, len(warn), len(bad)))
            log("一键体检：%d 项正常 / %d 项警告 / %d 项异常%s"
                % (okc, len(warn), len(bad),
                   ("（异常：" + "、".join(bad) + "）") if bad else ""),
                "警告" if bad else "自动")

        HQUEUE = queue.Queue()

        def poll_health():
            try:
                rid, res = HQUEUE.get_nowait()
            except queue.Empty:
                if dlg.winfo_exists():
                    dlg.after(150, poll_health)
                return
            render(rid, res)

        def run_check():
            if st["busy"]:
                return
            st["busy"] = True
            st["round"] += 1
            rid = st["round"]
            tip_var.set(L("正在检查，网络项大概需要几秒…"))
            for lamp, nm, dt in rows:
                lamp.configure(text="…", fg=MUTED)
                nm.configure(text="")
                dt.configure(text="")

            def work():
                try:
                    res = run_health_checks()
                except Exception as e:
                    res = [("体检", "bad", "检查出错：%s" % e)]
                HQUEUE.put((rid, res))
            threading.Thread(target=work, daemon=True).start()
            dlg.after(150, poll_health)

        brow = tk.Frame(dlg, bg=BG)
        brow.pack(fill="x", padx=20, pady=(14, 16))
        btn(brow, "重新体检", kind="go", command=run_check).pack(side="right")
        btn(brow, "关闭", command=dlg.destroy).pack(side="right", padx=8)
        dlg.bind("<Escape>", lambda e: dlg.destroy())
        dlg.geometry("820x560")          # 初始行还没文字，必须给定尺寸，否则窗口会缩成一小条
        tr_tree(dlg)
        _center(dlg)
        run_check()

    def open_updater():
        """检查更新弹窗：只检查、提示（选择升级）；下载走智能加速，不自动安装"""
        import webbrowser
        dlg = tk.Toplevel(root)
        dlg.title("检查更新")
        dlg.configure(bg=BG)
        dlg.transient(root)
        dlg.resizable(False, False)
        uc = update_cfg()
        tk.Label(dlg, text=L("检查更新"), bg=BG, fg=ACCENT,
                 font=("微软雅黑", 13, "bold")).pack(anchor="w", padx=24, pady=(18, 2))
        tk.Label(dlg, text=L("当前版本 v%s。只检查、提示，升不升级由你决定，不会强制也不会自动安装。") % APP_VERSION,
                 bg=BG, fg=MUTED, font=("微软雅黑", 9)).pack(anchor="w", padx=24, pady=(0, 12))
        auto_var = tk.BooleanVar(value=bool(uc.get("auto_check")))

        def on_auto():
            update_cfg()["auto_check"] = bool(auto_var.get())
            save_rules_quiet()
            log("启动时自动检查更新已%s（只提示，不自动安装）"
                % ("开启" if auto_var.get() else "关闭"), "自动")

        ToggleSwitch(dlg, "启动时自动检查（仅提示，不安装）", auto_var, command=on_auto,
                     parent_bg=BG, width=42, height=22,
                     font=("微软雅黑", 9)).pack(anchor="w", padx=24, pady=(0, 0))
        result_var = tk.StringVar(value=L("点「立即检查」联网核对最新版本（发现新版会自动开始下载，仍不会自动安装）。"))
        result_lbl = tk.Label(dlg, textvariable=result_var, bg=BG, fg=MUTED, justify="left",
                              wraplength=640, font=("微软雅黑", 9))
        result_lbl.pack(anchor="w", padx=24, pady=(14, 0))
        links = tk.Frame(dlg, bg=BG)
        links.pack(fill="x", padx=24)
        UQUEUE = queue.Queue()
        dl_state = {"busy": False}

        def copy_link(txt):
            try:
                root.clipboard_clear()
                root.clipboard_append(txt)
                set_status("已复制下载链接")
                log("下载链接已复制到剪贴板", "自动")
            except Exception:
                pass

        def clear_links():
            for w in links.winfo_children():
                w.destroy()

        def show_links(m, dl_label):
            """按清单里的链接摆按钮：下载（智能加速）、打开下载页、复制链接"""
            clear_links()
            if m.get("url") and not dl_state["busy"]:
                btn(links, dl_label, kind="go",
                    command=lambda: do_download(m)).pack(side="left", pady=(8, 0))
            if m.get("page") or m.get("url"):
                btn(links, "打开下载页",
                    command=lambda: webbrowser.open(m.get("page") or m.get("url"))
                    ).pack(side="left", padx=(8, 0), pady=(8, 0))
            if m.get("url"):
                btn(links, "复制下载链接", command=lambda: copy_link(m["url"])
                    ).pack(side="left", padx=(8, 0), pady=(8, 0))

        def show_result(has_new, m, err, record=True):
            if not dlg.winfo_exists():
                return
            if err:
                clear_links()
                result_lbl.configure(fg=AMBER if ("还没配置" in err or "manifest" in err) else RED)
                result_var.set(err)
                return
            if record:
                uc2 = update_cfg()
                uc2["last_check"] = int(time.time())
                uc2["latest"] = m["version"]
                uc2["latest_info"] = {k: m.get(k, "") for k in ("version", "url", "page", "sha256", "notes")} if has_new else {}
                save_rules_quiet()
            if not has_new:
                # 已是最新版本：只给一句提示，不显示下载/打开页/复制链接按钮
                clear_links()
                result_lbl.configure(fg=GREEN)
                result_var.set(L("已是最新版本（v%s）") % APP_VERSION)
                if record:
                    log("检查更新：已是最新版本（v%s）" % APP_VERSION, "自动")
                return
            result_lbl.configure(fg=AMBER)
            txt = L("发现新版本 v%s（当前 v%s）。是否升级由你决定。") % (m["version"], APP_VERSION)
            if m.get("notes"):
                txt += "\n\n" + L("更新说明：\n") + m["notes"]
            if m.get("sha256"):
                txt += "\n\nSHA256：" + m["sha256"]
            txt += "\n" + L("下载后替换 SmartRoute.exe 即可，旧配置会保留。")
            result_var.set(txt)
            if record:
                log("检查更新：发现新版本 v%s（当前 v%s），自动开始下载（仍需你决定何时替换）"
                    % (m["version"], APP_VERSION), "自动")
            show_links(m, "下载新版本（智能加速）")
            # 点「立即检查」发现新版就直接自动下载（只下载不安装）；打开弹窗时的缓存展示仍手动点
            if record and m.get("url") and not dl_state["busy"]:
                do_download(m)

        def show_dl_done(res, m):
            dl_state["busy"] = False
            if not dlg.winfo_exists():
                return
            clear_links()
            if not res.get("ok"):
                result_lbl.configure(fg=RED)
                result_var.set(L("下载失败：%s") % res.get("err", "?"))
                log("更新包下载失败：%s" % res.get("err"), "警告")
                if m:
                    btn(links, "重新下载", kind="go",
                        command=lambda: do_download(m)).pack(side="left", pady=(8, 0))
                return
            path = Path(res["path"])
            digest = ""
            try:
                h = hashlib.sha256()
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(1024 * 256), b""):
                        h.update(chunk)
                digest = h.hexdigest()
            except Exception:
                pass
            want = str(m.get("sha256") or "").strip().lower()
            if want and (not digest or digest != want):
                try:
                    path.unlink()
                except Exception:
                    pass
                result_lbl.configure(fg=RED)
                result_var.set(L("SHA256 不一致，别用这个文件！"))
                log("更新包 SHA256 校验失败，已删除下载文件：%s" % path, "警告")
                return
            rtxt = (L("经代理") if res["route"] == "proxy" else L("直连")) + " · " + L("智能选路")
            if res.get("parts", 1) > 1:
                rtxt += " · %d×" % res["parts"]
            txt = L("已下载 v%s → %s") % (m["version"], str(path)) + "\n"
            txt += L("大小 %.1f MB · 用时 %.1f 秒 · 平均 %s · %s") % (
                res["bytes"] / 1048576.0, res["seconds"], _fmt_rate(res["speed"]), rtxt)
            if want and digest:
                if want == digest:
                    result_lbl.configure(fg=GREEN)
                    txt += "\n" + L("SHA256 校验通过")
                    log("更新包已下载并校验通过：%s（%s）" % (path, _fmt_rate(res["speed"])), "自动")
                else:
                    result_lbl.configure(fg=RED)
                    txt += "\n" + L("SHA256 不一致，别用这个文件！")
                    log("更新包 SHA256 不一致：%s" % path, "警告")
            else:
                result_lbl.configure(fg=GREEN)
                log("更新包已下载：%s（%s）" % (path, _fmt_rate(res["speed"])), "自动")
            txt += "\n" + L("退出程序后，把新文件复制到程序目录、改名为 SmartRoute.exe 覆盖即可（配置保留）。")
            result_var.set(txt)
            btn(links, "打开所在文件夹", kind="go",
                command=lambda: _open_in_explorer(path)).pack(side="left", pady=(8, 0))

        def do_download(m):
            if dl_state["busy"]:
                return
            if not re.fullmatch(r"[0-9a-fA-F]{64}", str(m.get("sha256") or "")):
                result_lbl.configure(fg=RED)
                result_var.set(L("更新清单缺少有效 SHA256，已禁止下载不受校验的可执行文件。"))
                clear_links()
                return
            try:
                _require_https_url(m.get("url"), "更新包下载地址")
            except Exception as e:
                result_lbl.configure(fg=RED)
                result_var.set(str(e))
                clear_links()
                return
            dl_state["busy"] = True
            clear_links()
            url = str(m.get("url") or "")
            # 只允许使用 URL path 的安全文件名；拒绝反斜杠、目录段和控制字符。
            raw_name = unquote(urlparse(url).path.rsplit("/", 1)[-1]).strip()
            name = "".join(ch for ch in raw_name if ch.isalnum() or ch in "._-")
            if not name.lower().endswith(".exe") or name in ("", ".", ".."):
                safe_version = "".join(ch for ch in str(m.get("version") or "")
                                       if ch.isalnum() or ch in "._-") or "update"
                name = "SmartRoute-v%s.exe" % safe_version
            dest = BASE / "更新" / name
            pg = {"t": time.time(), "b": 0}

            def on_prog(done, total, route, nparts):
                now = time.time()
                if now - pg["t"] < 0.25 and done < total:
                    return
                pct = int(done * 100 / total) if total else 0
                sp = (done - pg["b"]) / max(0.2, now - pg["t"])
                pg["t"], pg["b"] = now, done
                rtxt = L("经代理") if route == "proxy" else L("直连")
                if nparts > 1:
                    rtxt += " · %d×" % nparts
                UQUEUE.put(("prog", L("正在下载 v%s：%d%%（%s / %s）· %s · %s") % (
                    m["version"], pct, "%.1f MB" % (done / 1048576.0),
                    "%.1f MB" % (total / 1048576.0) if total else "?",
                    _fmt_rate(sp), rtxt)))

            def work():
                try:
                    res = smart_download(url, str(dest), progress=on_prog, parts=4)
                except Exception as e:
                    res = {"ok": False, "err": str(e)}
                UQUEUE.put(("done", res, m))
            threading.Thread(target=work, daemon=True).start()

        def poll_update():
            if not dlg.winfo_exists():
                return
            try:
                while True:
                    item = UQUEUE.get_nowait()
                    if item[0] == "check":
                        show_result(item[1], item[2], item[3])
                    elif item[0] == "prog":
                        if dlg.winfo_exists():
                            result_lbl.configure(fg=FG)
                            result_var.set(item[1])
                    elif item[0] == "done":
                        show_dl_done(item[1], item[2])
            except queue.Empty:
                pass
            dlg.after(120, poll_update)

        def do_check(*_a):
            result_lbl.configure(fg=MUTED)
            result_var.set(L("正在检查…"))
            clear_links()

            def work():
                try:
                    has_new, m, err = check_update()
                    UQUEUE.put(("check", has_new, m, err))
                except Exception as e:
                    UQUEUE.put(("check", False, None, L("检查出错：%s") % e))
            threading.Thread(target=work, daemon=True).start()

        brow = tk.Frame(dlg, bg=BG)
        brow.pack(fill="x", padx=20, pady=(16, 18))
        btn(brow, "立即检查", kind="go", command=do_check).pack(side="right")
        btn(brow, "关闭", command=dlg.destroy).pack(side="right", padx=8)
        dlg.bind("<Escape>", lambda e: dlg.destroy())
        # 打开弹窗时不自动联网拉清单：上次检查已记录到新版的话，直接显示
        _lv, _li = cached_new_update()
        if _lv:
            if any(_li.get(k) for k in ("url", "page", "notes")):
                show_result(True, _li, "", record=False)
            else:
                result_lbl.configure(fg=AMBER)
                result_var.set(L("上次检查发现新版本 v%s（当前 v%s）。点「立即检查」获取下载链接与更新说明。")
                               % (_lv, APP_VERSION))
        _center(dlg)
        dlg.after(120, poll_update)

    def sync_ui_from_config():
        """配置被整体替换后（恢复出厂 / 导入配置），把界面控件同步成新配置"""
        try:
            c = core_cfg()
            node = c.get("node") or {}
            link_var.set(str(c.get("link") or ""))
            proto_var.set({"vmess": "VMess", "vless": "VLESS", "trojan": "Trojan",
                           "ss": "SS", "shadowsocks": "SS", "socks": "SOCKS5",
                           "http": "HTTP"}.get(str(node.get("proto") or "vmess").lower(), "VMess"))
            net_var.set(str(node.get("net") or "tcp"))
            tls_var.set(bool(node.get("tls")))
            n_host.set(str(node.get("host") or ""))
            n_port.set(str(node.get("port") or ""))
            n_id.set(str(node.get("id") or ""))
            n_pass.set(str(node.get("pass") or ""))
            n_path.set(str(node.get("path") or ""))
            n_sni.set(str(node.get("sni") or ""))
            u = up_cfg()
            up_en_var.set(bool(u.get("enabled", True)))
            leak_var.set(bool(u.get("allow_fallback", True)))
            host_var.set(str(u.get("host") or ""))
            port_var.set(str(u.get("http_port") or ""))
            auth_user_var.set(str(u.get("auth_user") or ""))
            auth_pass_var.set(str(u.get("auth_pass") or ""))
            dns_safe_var.set(bool(dns_cfg().get("safe")))
            guard_var.set(bool(guard_cfg().get("enabled", True)))
            auto_sw_var.set(bool(c.get("auto_switch", True)))
            auto_sub_var.set(bool(c.get("auto_refresh", False)))
            fb_var.set(bool(c.get("allow_fallback")))
            auto_var.set(autostart_enabled())
            node_info_var.set(node_summary(node))
            refresh_procs()
            refresh_domains()
            refresh_up()
            set_node_state()
            lang_cfg()
            en_var.set(LANG[0] == "en")
            apply_language()
        except Exception as e:
            log("刷新界面出错：%s" % e, "错误")

    def do_export_config():
        from tkinter import filedialog
        path = filedialog.asksaveasfilename(
            title="导出配置", defaultextension=".json",
            initialfile="SmartRoute-配置-%s.json" % time.strftime("%Y%m%d"),
            filetypes=[("JSON 配置", "*.json")], parent=root)
        if not path:
            return
        try:
            export_config(path)
            log("配置已导出：%s" % path, "自动")
            messagebox.showinfo(L("导出成功"),
                                L("配置已导出到：\n%s\n\n注意：文件里包含订阅地址、节点等敏感信息，请不要随便发给别人。")
                                % path)
        except Exception as e:
            messagebox.showerror(L("导出失败"), str(e))

    def do_import_config():
        from tkinter import filedialog
        path = filedialog.askopenfilename(
            title="导入配置", filetypes=[("JSON 配置", "*.json"), ("所有文件", "*.*")],
            parent=root)
        if not path:
            return
        try:
            new_rules = load_config_file(path)
        except Exception as e:
            messagebox.showerror(L("导入失败"), str(e))
            return
        if not messagebox.askyesno(
                L("导入配置"),
                L("将用文件里的配置覆盖当前全部配置\n（进程/域名规则、上游、节点、订阅、DNS 等），并立即生效。\n\n"
                  "当前配置会自动备份到 备份 文件夹。\n继续吗？")):
            return
        save_rules()                     # 先落盘 + 自动备份当前配置
        RULES.clear()
        RULES.update(new_rules)
        save_rules()
        sync_ui_from_config()
        log("已导入配置 %s（进程规则 %d 条，域名规则 %d 条）" % (
            Path(path).name, len(RULES.get("process_rules") or {}),
            len(RULES.get("domain_rules") or [])), "自动")
        messagebox.showinfo(L("导入成功"),
                            L("配置已导入并生效。\n如果多功能订阅的开关状态有变化，请到「多功能订阅」页点「启用」或「停用」。"))

    def add_proc_manual():
        name = ask_text("手动添加进程", "输入要单独设置的进程名", "studio64.exe")
        if not name:
            return
        name = name.strip()
        if not name.lower().endswith(".exe"):
            name += ".exe"
        act = choose_action("进程：" + name)
        if not act:
            return
        RULES.setdefault("process_rules", {})[name] = act
        save_rules()
        refresh_procs()
        log("已添加进程规则：%s → %s" % (name, action_cn(act)), "自动")

    def refresh_domains():
        for item in dtree.get_children():
            dtree.delete(item)
        for r in RULES.get("domain_rules", []):
            dtree.insert("", "end", values=(r.get("suffix"), action_cn(r.get("action"))))

    def add_domain():
        suf = ask_text("添加域名规则", "输入域名后缀（不用带 http://）", "google.com")
        if not suf:
            return
        suf = suf.strip().lstrip(".").lower()
        act = choose_action("域名：" + suf)
        if not act:
            return
        RULES.setdefault("domain_rules", []).append({"suffix": suf, "action": act})
        save_rules()
        refresh_domains()
        log("已添加域名规则：%s → %s" % (suf, action_cn(act)), "自动")

    def del_domain():
        sel = dtree.selection()
        if not sel:
            return
        for sid in sel:
            suf = dtree.item(sid, "values")[0]
            RULES["domain_rules"] = [r for r in RULES.get("domain_rules", []) if r.get("suffix") != suf]
        save_rules()
        refresh_domains()

    def on_up_enabled():
        u = up_cfg()
        u["enabled"] = bool(up_en_var.get())
        STATE.pop("last_good", None)
        save_state(STATE)
        save_rules()
        refresh_up()
        if u["enabled"]:
            log("上游代理已开启（%s）"
                % ("手动固定 %s:%s" % (u.get("host"), u.get("http_port"))
                   if u.get("mode") == "manual" and u.get("host") else "自动扫描"),
                "自动")
            if u.get("mode", "auto") == "auto":
                threading.Thread(target=do_scan_up, daemon=True).start()
        else:
            log("上游代理已关闭：需要走代理的请求现在直连（多功能订阅不受影响）", "警告")

    def manual_upstream():
        h, p = host_var.get().strip(), port_var.get().strip()
        if not h or not p.isdigit():
            messagebox.showwarning("提示", "请填写正确的地址和端口")
            return
        u = up_cfg()
        try:
            port = int(p)
            proto = str(u.get("proto") or "http").lower()
            if not 1 <= port <= 65535:
                raise ValueError("端口范围必须是 1-65535")
        except Exception as e:
            messagebox.showwarning("提示", str(e))
            return
        candidate = {"host": h, "port": port, "proto": proto,
                     "auth_user": auth_user_var.get().strip(),
                     "auth_pass": auth_pass_var.get(),
                     "name": "%s:%d (%s)" % (h, port, proto.upper())}
        if core_cfg().get("enabled"):
            messagebox.showwarning("暂不能切换", "多功能订阅当前独占上游。请先停用多功能订阅。")
            return
        def verify_then_save():
            ok, elapsed, detail = test_upstream_profile(candidate)
            def finish():
                if not ok:
                    log("手动上游验证失败：%s（%s）" % (candidate["name"], detail), "警告")
                    messagebox.showwarning("未保存", "代理隧道验证失败：%s\n当前上游保持不变。" % detail)
                    return
                save_upstream_profile(h, port, proto, auth_user=candidate["auth_user"],
                                      auth_pass=candidate["auth_pass"])
                up_cfg()["enabled"] = True
                up_en_var.set(True)
                save_rules()
                refresh_profile_combo()
                refresh_up()
                log("已验证并切换上游：%s，延迟 %d ms" % (candidate["name"], elapsed), "自动")
                messagebox.showinfo("切换成功", "%s 已验证可用，延迟 %d ms。" % (candidate["name"], elapsed))
            root.after(0, finish)
        threading.Thread(target=verify_then_save, daemon=True).start()

    def auto_upstream():
        u = up_cfg()
        u.update({"mode": "auto", "host": "auto", "http_port": 0,
                  "selected_profile": ""})
        up_en_var.set(bool(u.get("enabled", True)))
        save_rules()
        STATE.pop("last_good", None)
        save_state(STATE)
        refresh_up()
        log("上游已恢复为全自动扫描", "自动")

    def clear_log():
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        flush_log_disk(0.6)
        with _log_file_lock:
            if LOG_PATH.exists():
                shutil.copy2(str(LOG_PATH), str(LOG_DIR / ("log_%s.txt" % time.strftime("%Y%m%d_%H%M%S"))))
                _prune_logs()
            try:
                open(LOG_PATH, "w", encoding="utf-8").close()
            except Exception:
                pass
            _log_bytes[0] = 0         # 清空后字节计数归零，否则会提前滚动
        logtext.configure(state="normal")
        logtext.delete("1.0", "end")
        logtext.configure(state="disabled")
        log("日志已清空（旧日志已备份到 日志/ 文件夹）", "自动")

    def do_restore_proxy():
        """只恢复系统代理到原来的设置，程序继续运行（守护同时暂停，不会抢回来）"""
        TAKEN["on"] = False
        try:
            restore_system_proxy(OLD_PROXY)
            set_status("● 系统代理已恢复（程序仍在运行）")
            status_lbl.configure(foreground=AMBER)
            log("系统代理已恢复，程序继续运行。点「重新接管」可再次接管。", "自动")
        except Exception as e:
            log("恢复系统代理失败：%s" % e, "警告")

    def do_takeover():
        """重新让系统代理指向本程序"""
        global OLD_PROXY
        try:
            OLD_PROXY = set_system_proxy("http://127.0.0.1:8765/proxy.pac")
            TAKEN["on"] = True
            set_status("● 系统接管中")
            status_lbl.configure(foreground=GREEN)
            log("已重新接管系统代理（PAC + 静态代理，浏览器和程序都生效）", "自动")
            threading.Thread(target=_selfcheck, daemon=True).start()
        except Exception as e:
            log("重新接管失败：%s" % e, "警告")

    def confirm_reset():
        """深色确认框：列表写清楚会删什么、不会删什么，默认焦点在「取消」上"""
        dlg = tk.Toplevel(root)
        dlg.title("恢复出厂设置")
        dlg.configure(bg=BG)
        dlg.resizable(False, False)
        dlg.transient(root)
        res = {"ok": False}

        tk.Label(dlg, text="恢复出厂设置", bg=BG, fg=RED,
                 font=("微软雅黑", 13, "bold")).pack(padx=28, pady=(20, 8))
        body = ("配置会回到刚装好的状态：\n"
                "· 进程规则、域名规则、上游设置、节点、订阅、历史记录全部清空\n"
                "· 删除 日志\\ 和 备份\\ 里的全部内容\n"
                "· 清空 核心\\ 的内核配置与日志\n\n"
                "不会删除：SmartRoute.exe、核心\\xray.exe、核心\\里的图标、\n"
                "README、源码包。\n"
                "系统代理保持接管，网络不会断。\n\n"
                "恢复后需要重新解析并启用节点。")
        tk.Label(dlg, text=body, bg=BG, fg=MUTED, justify="left",
                 font=("微软雅黑", 9)).pack(padx=28, pady=(0, 16))

        row = tk.Frame(dlg, bg=BG)
        row.pack(padx=24, pady=(0, 20))

        def ok():
            res["ok"] = True
            dlg.destroy()

        btn(row, "确定恢复", kind="danger", command=ok).pack(side="left", padx=6)
        btn(row, "取消", command=dlg.destroy).pack(side="left", padx=6)
        dlg.bind("<Escape>", lambda e: dlg.destroy())
        tr_tree(dlg)
        _center(dlg)
        root.wait_window(dlg)
        return res["ok"]

    def do_factory_reset():
        if not confirm_reset():
            return
        ok, msg = factory_reset()
        # 界面也跟着回出厂：清空表单、开关回默认、列表重载
        sync_ui_from_config()
        set_msg(msg, ok)

    def do_exit():
        TAKEN["on"] = False
        log("程序退出，正在还原系统代理…", "自动")
        flush_log_disk(0.6)
        try:
            stop_core()
        except Exception:
            pass
        try:
            restore_system_proxy(OLD_PROXY)
        except Exception:
            pass
        try:
            PROXY_SERVER.shutdown()
            PAC_SERVER.shutdown()
            SOCKS_SERVER and SOCKS_SERVER.shutdown()
        except Exception:
            pass
        try:
            TRAY.remove()
        except Exception:
            pass
        root.destroy()

    def drain_log():
        while True:
            try:
                line = _log_queue.get_nowait()
            except queue.Empty:
                break
            tag = None
            if "[警告]" in line:
                tag = "warn"
            elif "[错误]" in line:
                tag = "error"
            elif "→ 直连" in line:
                tag = "direct"
            elif "→ 代理" in line:
                tag = "proxy"
            elif "[自动]" in line:
                tag = "auto"
            logtext.configure(state="normal")
            if tag:
                logtext.insert("end", line + "\n", tag)
            else:
                logtext.insert("end", line + "\n")
            logtext.see("end")
            logtext.configure(state="disabled")
        root.after(180, drain_log)

    _tr_last = [time.time(), TRAFFIC["up"], TRAFFIC["down"]]
    _gh_last = [0]

    def refresh_stats():
        count_var.set(L("请求 %d  ·  直连 %d  ·  代理 %d  ·  连接 %d") %
                      (STATS["total"], STATS["direct"], STATS["proxy"],
                       max(0, TRAFFIC["conn"])))
        now = time.time()
        dt = max(0.2, now - _tr_last[0])
        up_r = max(0, (TRAFFIC["up"] - _tr_last[1]) / dt)
        dn_r = max(0, (TRAFFIC["down"] - _tr_last[2]) / dt)
        _tr_last[0], _tr_last[1], _tr_last[2] = now, TRAFFIC["up"], TRAFFIC["down"]
        traffic_var.set("↑ %s  ↓ %s" % (_fmt_rate(up_r), _fmt_rate(dn_r)))
        if GUARD_HIT[0] != _gh_last[0]:
            _gh_last[0] = GUARD_HIT[0]
            set_status("● 系统接管中（系统代理被改动过，已自动接回）")
            status_lbl.configure(foreground=GREEN)
        if UI_DIRTY[0]:
            UI_DIRTY[0] = False
            try:
                set_node_state()
                refresh_up()
            except Exception:
                pass
        root.after(1000, refresh_stats)

    # ---------- 托盘 ----------
    global TRAY
    root.update_idletasks()
    try:
        hwnd = int(root.frame(), 16)
        if IS_WIN:
            WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND,
                                         wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
            user32.CallWindowProcW.argtypes = [WNDPROC, wintypes.HWND, wintypes.UINT,
                                               wintypes.WPARAM, wintypes.LPARAM]
            user32.CallWindowProcW.restype = ctypes.c_ssize_t
            old_proc = [None]

            def wndproc(h, msg, wparam, lparam):
                try:
                    if msg == 0x0400 + 100:  # 托盘回调
                        event = lparam & 0xFFFF
                        if event == 0x0203:  # 双击左键
                            root.after(0, root.deiconify)
                        elif event == 0x0205:  # 右键
                            def popup():
                                menu = user32.CreatePopupMenu()
                                user32.AppendMenuW(menu, 0, 1, "显示面板")
                                user32.AppendMenuW(menu, 0, 3, "恢复系统代理")
                                user32.AppendMenuW(menu, 0, 4, "重新接管")
                                user32.AppendMenuW(menu, 0, 2, "退出程序")
                                pt = wintypes.POINT()
                                user32.GetCursorPos(ctypes.byref(pt))
                                cmd = user32.TrackPopupMenu(menu, 0x0100, pt.x, pt.y, 0, h, None)
                                user32.DestroyMenu(menu)
                                if cmd == 1:
                                    root.after(0, root.deiconify)
                                elif cmd == 2:
                                    root.after(0, do_exit)
                                elif cmd == 3:
                                    root.after(0, do_restore_proxy)
                                elif cmd == 4:
                                    root.after(0, do_takeover)
                            root.after(0, popup)
                        return 0
                except Exception:
                    pass
                if old_proc[0] is not None:
                    return user32.CallWindowProcW(old_proc[0], h, msg, wparam, lparam)
                return 0

            wndproc_ref = WNDPROC(wndproc)
            root._wndproc_ref = wndproc_ref
            prev = user32.SetWindowLongPtrW(hwnd, -4, ctypes.cast(wndproc_ref, ctypes.c_void_p).value)
            if prev:
                old_proc[0] = ctypes.cast(prev, WNDPROC)
        TRAY = TrayIcon(hwnd, find_icon() or (CORE_DIR / ICON_NAME),
                        lambda: root.after(0, root.deiconify), do_exit)
    except Exception:
        TRAY = None

    def on_close():
        root.withdraw()
        set_status("● 后台运行中（托盘可唤醒）")

    def tr_tree(w):
        """把控件树里的静态中文换成当前语言。首次调用时记住中文原文，切换语言可反复调用"""
        try:
            if isinstance(w, BevelButton):
                w.retranslate()
            elif isinstance(w, ToggleSwitch):
                w.retranslate()
            elif isinstance(w, (tk.Label, ttk.Label)) and not getattr(w, "_no_tr", False):
                cur = str(w.cget("text"))
                orig = getattr(w, "_zh_text", None)
                if orig is None:
                    orig = cur
                    w._zh_text = orig
                if orig.strip():
                    want = L(orig)
                    if cur != want:
                        w.configure(text=want)
            elif isinstance(w, ttk.Notebook):
                tabs = getattr(w, "_zh_tabs", None)
                ids = w.tabs()
                if tabs is None or set(tabs.keys()) != set(ids):
                    tabs = dict((tid, str(w.tab(tid, "text"))) for tid in ids)
                    w._zh_tabs = tabs
                for tid in ids:
                    orig = tabs.get(tid)
                    if orig:
                        w.tab(tid, text=L(orig))
            elif isinstance(w, ttk.Treeview):
                heads = getattr(w, "_zh_heads", None)
                ids = list(w["columns"])
                if heads is None or set(heads.keys()) != set(ids):
                    heads = dict((cid, str(w.heading(cid).get("text", ""))) for cid in ids)
                    w._zh_heads = heads
                for cid in ids:
                    orig = heads.get(cid)
                    if orig:
                        w.heading(cid, text=L(orig))
            elif isinstance(w, (tk.Tk, tk.Toplevel)):
                orig = getattr(w, "_zh_title", None)
                if orig is None:
                    orig = w.title()
                    w._zh_title = orig
                w.title(L(orig))
        except Exception:
            pass
        try:
            for ch in w.winfo_children():
                tr_tree(ch)
        except Exception:
            pass

    def apply_language():
        """切换语言后：静态文字重译 + 动态文字重刷"""
        tr_tree(root)
        try:
            sub_lbl.configure(text=L("  SMART ROUTE v%s  ·  智能 / 自动 / 科技") % APP_VERSION)
            status_var.set(L(status_key["s"]) + _socks_tip())
        except Exception:
            pass
        try:
            refresh_procs()
            refresh_domains()
            refresh_up()
            set_node_state()
        except Exception as e:
            log("切换语言后刷新出错：%s" % e, "错误")

    root.protocol("WM_DELETE_WINDOW", on_close)
    tr_tree(root)
    refresh_procs()
    refresh_domains()
    refresh_up()
    set_node_state()
    refresh_stats()
    drain_log()

    # 启动时内核在后台线程里拉起，界面首帧可能还没等到它起来；
    # 每秒对一下「内核是否真的在跑 / 启用开关」状态，变了就刷新灯和文案
    _tick_seen = {"key": None}

    def _core_state_tick():
        try:
            c = core_cfg()
            key = (core_running(), bool(c.get("enabled")))
            if key != _tick_seen["key"]:
                _tick_seen["key"] = key
                set_node_state()
                refresh_up()
        except Exception:
            pass
        root.after(1000, _core_state_tick)

    root.after(800, _core_state_tick)

    def _auto_update_check():
        uc = update_cfg()
        if not uc.get("auto_check") or not str(uc.get("manifest") or "").strip():
            return

        def work():
            has_new, m, err = check_update()
            try:
                uc["last_check"] = int(time.time())
                if m:
                    uc["latest"] = m["version"]
                    uc["latest_info"] = ({k: m.get(k, "") for k in ("version", "url", "page", "sha256", "notes")}
                                         if has_new else {})
                save_rules_quiet()
            except Exception:
                pass
            if has_new:
                log("发现新版本 v%s（当前 v%s），去总览页点「⟳ 检查更新」查看"
                    % (m["version"], APP_VERSION), "自动")

        threading.Thread(target=work, daemon=True).start()

    root.after(5000, _auto_update_check)
    log("控制面板已就绪", "自动")
    return root


# ============================================================
# 主流程
# ============================================================
RULES = {}
RULES_ENGINE = None
PROXY_SERVER = None
PAC_SERVER = None
PROXY_PORT = 8899
OLD_PROXY = None
TRAY = None


def main():
    global RULES, RULES_ENGINE, PROXY_SERVER, PAC_SERVER, PROXY_PORT, OLD_PROXY, SOCKS_SERVER

    if not acquire_instance_lock():
        print("SmartRoute 已在运行，本次启动已取消。")
        return False

    _ensure_data("rules.json")
    _ensure_data("china_ip_list.txt")
    _migrate_legacy_assets()
    _migrate_legacy_logs()
    try:
        with open(RULES_PATH, "r", encoding="utf-8") as f:
            RULES = json.load(f)
    except Exception as e:
        log("规则读取失败，使用默认配置：%s" % e, "警告")
        RULES = {"default": "auto", "process_rules": {}, "domain_rules": [],
                 "upstream": {"mode": "auto"}}

    # 旧版本解析订阅后会把输入框写成选中节点的单节点链接；
    # 订阅用户的输入框只保留订阅总地址，这里把历史残留修正回来
    try:
        _cc = RULES.get("core")
        if isinstance(_cc, dict):
            _sub = str(_cc.get("sub_url") or "").strip()
            _lnk = str(_cc.get("link") or "").strip()
            if _sub and is_sub_url(_sub) and _lnk and not is_sub_url(_lnk):
                _pool_links = {str(n.get("link") or "") for n in (_cc.get("pool") or [])
                               if isinstance(n, dict)}
                _node_link = str((_cc.get("node") or {}).get("link") or "")
                if _lnk in _pool_links or (_node_link and _lnk == _node_link):
                    _cc["link"] = _sub
                    save_rules_quiet()
    except Exception:
        pass

    try:
        PROXY_PORT = int(RULES.get("listen", {}).get("http", "127.0.0.1:8899").split(":")[-1])
    except Exception:
        PROXY_PORT = 8899

    # 端口已被占用通常说明另一个 SmartRoute 实例（常见是还留在托盘的旧版本）在运行。
    # 以前 allow_reuse_address 在 Windows 上会让两个进程同时绑定成功、请求一半一半分流，
    # 表现为体检乱报、HTTPS/DoH 间歇失败；这里在碰系统代理之前就明确拦住并提示用户。
    if _startup_port_busy(PROXY_PORT):
        msg = (
            "检测到 127.0.0.1:%d 已被占用，SmartRoute 无法启动。\n\n"
            "通常是因为另一个 SmartRoute 实例仍在运行（常见于旧版本还留在系统托盘）。\n"
            "请右键任务栏右下角的 SmartRoute 托盘图标 →「退出程序」，\n"
            "确认退出后再重新打开本程序。\n\n"
            "本次启动已取消，没有改动你的系统代理设置。"
        ) % PROXY_PORT
        log("检测到端口 %d 已被占用（可能已有另一个 SmartRoute 实例在运行），本次启动取消" % PROXY_PORT, "错误")
        _show_startup_message(msg)
        return False

    # 若上次异常退出留下代理快照，先只恢复仍由本程序持有的注册表项。
    if IS_WIN and _load_proxy_snapshot():
        restore_system_proxy(_load_proxy_snapshot())

    lang_cfg()                 # 界面语言（zh 默认 / en）
    RULES_ENGINE = RuleEngine(RULES)
    log("智能路由启动，正在初始化全自动分流…", "自动")

    # PAC 内容由 build_pac() 实时生成（严格模式会自动去掉 DIRECT 兜底）
    PACHandler.body = build_pac()

    try:
        PROXY_SERVER = ProxyServer(("127.0.0.1", PROXY_PORT), ProxyHandler)
    except Exception as e:
        log("分流引擎启动失败：%s" % e, "警告")
        _show_startup_message(
            "分流引擎（127.0.0.1:%d）启动失败：%s\n\n"
            "端口可能被另一个 SmartRoute 实例或其它程序占用。\n"
            "请先从托盘退出旧实例或关闭占用端口的程序，再重新打开本程序。" % (PROXY_PORT, e)
        )
        return False
    threading.Thread(target=PROXY_SERVER.serve_forever, daemon=True).start()
    log("分流引擎已启动：127.0.0.1:%d" % PROXY_PORT, "自动")

    try:
        PAC_SERVER = PACServer(("127.0.0.1", PAC_PORT), PACHandler)
    except Exception as e:
        log("PAC 服务启动失败：%s" % e, "警告")
        try:
            PROXY_SERVER.shutdown()
            PROXY_SERVER.server_close()
        except Exception:
            pass
        PROXY_SERVER = None
        _show_startup_message(
            "PAC 服务（127.0.0.1:%d）启动失败：%s\n\n"
            "通常是另一个 SmartRoute 实例仍在运行。请先从托盘退出旧实例再重试。\n"
            "本次启动已取消，没有改动你的系统代理设置。" % (PAC_PORT, e)
        )
        return False
    threading.Thread(target=PAC_SERVER.serve_forever, daemon=True).start()
    try:
        OLD_PROXY = set_system_proxy("http://127.0.0.1:%d/proxy.pac" % PAC_PORT)
        TAKEN["on"] = True
        log("系统代理已接管：PAC + 静态代理 127.0.0.1:%d（浏览器和其它程序都生效）"
            % PROXY_PORT, "自动")
        threading.Thread(target=_selfcheck, daemon=True).start()
    except Exception as e:
        log("PAC 服务启动失败：%s" % e, "警告")

    try:
        start_socks5()
    except Exception as e:
        log("SOCKS5 入口启动失败：%s" % e, "警告")

    # 多功能订阅：上次开着就自动恢复（后台进行，不拖慢界面）
    def _boot_core():
        c = core_cfg()
        if start_core(c.get("node")):
            return
        # 启动失败绝不偷偷换成局域网/直连：否则界面写着「用节点」实际没走，
        # 那才是真正会出事的情况。严格模式照拦，看护线程一直重试。
        log("多功能订阅没能启动：代理流量已被拦截（不会偷跑直连）。看护线程会继续重试", "错误")
        if c.get("auto_switch") and pool_nodes():
            switch_node("启动失败")

    _c = core_cfg()
    if _c.get("enabled") and (_c.get("node") or {}).get("host"):
        log("正在按上次的设置恢复多功能订阅…", "自动")
        threading.Thread(target=_boot_core, daemon=True).start()
    elif up_cfg().get("enabled", True) and up_cfg().get("mode", "auto") == "auto":
        threading.Thread(target=lambda: scan_upstream(quick=True), daemon=True).start()

    # 后台看护：节点探活 / 自动换节点 / 定时刷新订阅 / 上游掉了自动重扫
    start_watchdog()
    # 系统代理守护：被其它软件改掉/关掉后自动接管回来
    start_proxy_guard()

    root = build_gui({})
    if "--tray" in sys.argv[1:]:
        root.withdraw()
    root.mainloop()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        log("程序异常：\n" + traceback.format_exc(), "错误")
        raise
