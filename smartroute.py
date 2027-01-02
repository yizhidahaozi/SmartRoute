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
import re
import sys
import html
import hmac
import json
import time
import base64
import hashlib
import mimetypes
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
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, parse_qsl, unquote, quote, urlsplit, parse_qs
import urllib.request

import http.client
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000 if IS_WIN else 0
APP_VERSION = "2.6.1"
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
    "● 已最小化到任务栏（托盘不可用）": "● Minimized to taskbar (tray unavailable)",
    "显示面板": "Show Panel",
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
    # —— 域名规则页 ——
    "域名规则优先（先按域名分流，再按进程）": "Domain rules first (domain before process)",
    "处理方式：直连 = 不经过代理，代理 = 走你的代理软件。下面的开关决定域名规则和进程规则谁先生效。":
        "Actions: Direct = no proxy, Proxy = via your proxy. The switch below decides which list wins: domain rules or process rules.",
    "域名规则优先已开启：先按域名规则分流，再按进程规则（浏览器走代理时，设了直连的域名仍直连）":
        "Domain rules first ON: domain rules apply before process rules (domains set to Direct stay direct even if the browser is set to Proxy)",
    "域名规则优先已关闭：先按进程规则分流，再按域名规则（默认）":
        "Domain rules first OFF: process rules apply before domain rules (default)",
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
    # —— 文件共享页 ——
    "文件共享": "File Share",
    "手机 / 平板连同一 Wi‑Fi，打开地址即可直接下载（免口令）；锁定分享对象后仅它能访问，APK 可直推安装。只在局域网内可见。":
        "LAN file sharing: phones/tablets/other PCs on the same Wi‑Fi can open the address below and download directly, no PIN needed. Lock a target device and only it can access the share, and APKs can be pushed to it directly. Visible only on your local network.",
    "开启局域网共享": "Enable LAN sharing",
    "● 共享服务运行中  ·  端口 %d": "● Sharing on  ·  port %d",
    "○ 共享服务已停止": "○ Sharing stopped",
    "未开启 · 打开开关后这里显示访问地址": "Off · turn on to show the share address",
    "其它网卡地址：": "Other adapters: ",
    "共享文件夹": "Shared folder",
    "打开文件夹": "Open Folder",
    "更换文件夹": "Change Folder",
    "应用": "Apply",
    "允许局域网设备上传": "Allow LAN uploads",
    "访问口令": "Access PIN",
    "保存": "Save",
    "共享文件": "Shared Files",
    "刷新": "Refresh",
    "文件名": "File name",
    "大小": "Size",
    "修改时间": "Modified",
    "复制地址": "Copy URL",
    "打开网页": "Open Page",
    "共 %d 个 · %s": "%d files · %s",
    "暂无文件": "No files",
    "下载 %d 次 · 上传 %d 次": "%d downloads · %d uploads",
    "上传已开启（同一 Wi‑Fi 下知道地址的人都能传文件进来）": "Uploads on (anyone on this Wi‑Fi with the address can send files)",
    "上传已关闭（局域网设备只能下载）": "Uploads off (LAN devices can only download)",
    "访问口令：已设置": "Access PIN: set",
    "访问口令：未设置（同一 Wi‑Fi 下都能访问）": "Access PIN: not set (anyone on this Wi‑Fi can open it)",
    # —— 文件共享：分享对象（设备锁定） ——
    "分享对象": "Share target",
    "扫描局域网设备": "Scan LAN devices",
    "推送到锁定设备": "Push to locked device",
    "已发现设备": "Found devices",
    "（还没扫描 · 可直接在下面填 IP 和名称）": "(not scanned yet · fill in IP and name below)",
    "IP 地址": "IP address",
    "设备名称": "Device name",
    "锁定到此设备": "Lock to this device",
    "解除锁定": "Unlock",
    "● 已锁定：%s  ·  %s": "● Locked: %s  ·  %s",
    "○ 未锁定 · 同一 Wi‑Fi 下所有设备打开地址都能直接访问":
        "○ Unlocked · any device on this Wi‑Fi can open the page",
    "点「扫描局域网设备」从列表里选中即可锁定（也可以直接填 IP 和名称），锁定后只有它能访问、APK 可直接推送安装。":
        "Click Scan LAN devices and pick one to lock it (or type IP and name); then only it can open the page and APKs can be pushed to it directly.",
    "仅这台设备能访问（免口令）；选中文件（或双击 APK）点「推送到锁定设备」：APK 直接安装，其他文件进手机「下载」目录。":
        "Only this device can open the page (no PIN). Select a file (or double-click an APK) and click Push to locked device: APKs are installed directly, other files go to the phone's Download folder.",
    "正在扫描… %d/%d": "Scanning… %d/%d",
    "选择一台设备（共 %d 台）": "Pick a device (%d found)",
    "没有发现设备 · 可直接填写 IP 和名称": "No devices found · fill in IP and name manually",
    "上传已开启（仅锁定的设备可传回文件）": "Uploads on (only the locked device can send files)",
    "上传已关闭（设备只能下载）": "Uploads off (devices can only download)",
    "已锁定到「%s」%s（其他设备访问会被拒绝）":
        "Locked to \"%s\" %s (other devices are rejected)",
    "锁定生效时口令不参与校验（锁定设备免口令）":
        "PIN is ignored while locked (the locked device needs no PIN)",
    "不需要口令：同一 Wi‑Fi 下打开地址即可直接下载":
        "No PIN needed: anyone on this Wi‑Fi can open the address and download",
    "设备": "Device",
    "安装 APK 到「%s」": "Install APK to \"%s\"",
    "把 %s 安装到 %s（%s）": "Install %s on %s (%s)",
    "手机需开启「开发者选项 → 无线调试」，并和电脑在同一个 Wi‑Fi。":
        "Enable Developer options → Wireless debugging on the phone, on the same Wi‑Fi as this PC.",
    "ADB 状态：检测中…": "ADB: checking…",
    "① 首次连接（Android 11+）：手机「无线调试 → 使用配对码配对设备」":
        "① First time (Android 11+): phone Wireless debugging → Pair device with pairing code",
    "配对端口": "Pair port",
    "配对码": "Pair code",
    "配对": "Pair",
    "② 连接设备：填手机「无线调试」页显示的端口（旧设备默认 5555）":
        "② Connect: enter the port shown on the phone's Wireless debugging page (5555 for older devices)",
    "端口": "Port",
    "连接设备": "Connect",
    "开始安装": "Install now",
    "关闭": "Close",
    "发送文件": "Send file",
    "发送文件到「%s」": "Send file to \"%s\"",
    "把 %s 发送到 %s（%s）的「下载」文件夹": "Send %s to %s (%s) → Download folder",
    "正在安装 %s …": "Installing %s …",
    "正在发送 %s …": "Sending %s …",
    "安装成功 ✓": "Installed ✓",
    "发送成功 ✓": "Sent ✓",
    "安装失败": "Install failed",
    "发送失败": "Send failed",
    "安装完成": "Install complete",
    "发送完成": "Sent",
    "已把「%s」安装到 %s（%s）。": "Installed \"%s\" on %s (%s).",
    "已把「%s」发送到 %s（%s）的 Download 文件夹。": "Sent \"%s\" to %s (%s) → Download folder.",
    "APK 已推送到 %s（%s）：%s": "APK pushed to %s (%s): %s",
    "文件已推送到 %s（%s）：%s": "File pushed to %s (%s): %s",
    "APK 推送安装失败：%s": "APK push install failed: %s",
    "文件推送失败：%s": "File push failed: %s",
    # —— 推送对话框（自动连接 / 安装或只发送） ——
    "把 %s 发到 %s（%s）": "Send %s to %s (%s)",
    "安装到手机，还是只发送到手机？选一个就行":
        "Install on the phone, or just send the file? Pick one",
    "安装到手机": "Install on phone",
    "只发送到手机": "Send file only",
    "发送到手机": "Send to phone",
    "正在自动查找手机并连接…": "Finding the phone and connecting…",
    "还没配对过：手机「开发者选项 → 无线调试 → 使用配对码配对设备」":
        "Not paired yet: phone Developer options → Wireless debugging → Pair device with pairing code",
    "6 位配对码": "6-digit code",
    "配对并继续": "Pair & continue",
    "手动填端口": "Enter ports manually",
    "连接端口": "Connect port",
    "已连接：%s": "Connected: %s",
    "发现无线调试端口：%s": "Wireless debugging port found: %s",
    "发现配对端口：%s（手机配对弹窗开着）": "Pairing port found: %s (phone pairing dialog is open)",
    "设备未授权：请在手机上点「允许」，再点一次按钮":
        "Device unauthorized: tap Allow on the phone, then click the button again",
    "手机还没和电脑配对过：在手机上点「使用配对码配对设备」，把弹窗里的 6 位配对码填进来":
        "Not paired with this PC yet: on the phone tap \"Pair device with pairing code\" and enter the 6-digit code shown there",
    "正在配对…": "Pairing…",
    "配对失败：": "Pairing failed: ",
    "请检查配对码": "check the pairing code",
    "配对成功 ✓ 正在连接…": "Paired ✓ connecting…",
    "配对成功，但连接失败：确认手机「无线调试」还开着，再点一次操作按钮":
        "Paired, but could not connect: make sure Wireless debugging is still on, then click the action button again",
    "已发送到手机 ✓": "Sent to phone ✓",
    "请填写手机上显示的 6 位配对码": "Enter the 6-digit pairing code shown on the phone",
    # —— 文件共享页：折叠区（设置 / 分享对象） ——
    "设置": "Settings",
    "端口 %d": "Port %d",
    "口令": "PIN",
    "上传": "Uploads",
    "文件夹": "Folder",
    "开": "on",
    "关": "off",
    "允许上传": "Allow uploads",
    "+ 添加文件": "+ Add Files",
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
INSTANCE_PID_PATH = BASE / ".smartroute.pid"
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
        # 记下当前实例 PID：后启动的实例据此区分「新版（可唤醒）」和「旧版（没有唤醒通道）」
        try:
            INSTANCE_PID_PATH.write_text(str(os.getpid()), encoding="ascii")
        except Exception:
            pass
        return True
    except Exception as e:
        log("单实例锁创建失败：%s" % e, "错误")
        return False


def _read_instance_pid():
    try:
        return int(INSTANCE_PID_PATH.read_text(encoding="ascii").strip())
    except Exception:
        return 0


def _pid_alive(pid):
    """PID 对应进程是否还活着（用于排除残留的旧 PID 文件）"""
    if not IS_WIN or not pid:
        return False
    try:
        k32 = ctypes.windll.kernel32
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        k32.CloseHandle(h)
        return True
    except Exception:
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
        # domain_first=True：先按域名规则分流，再按进程规则（默认关，进程规则优先）
        self.domain_first = bool(rules.get("domain_first"))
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
        proc_action = self.proc.get(proc_key)
        dom_action = dom_suf = None
        for suf, action in self.domains:
            if host_l == suf or host_l.endswith("." + suf):
                dom_action, dom_suf = action, suf
                break
        if self.domain_first:
            # 域名规则优先：先按域名分流，再按进程。适合「浏览器走代理，但里面某些域名直连」
            if dom_action is not None:
                return dom_action, "域名规则：.%s" % dom_suf
            if proc_action is not None:
                return proc_action, "进程规则：%s" % proc_name
        else:
            # 默认：进程规则优先（老版本行为）
            if proc_action is not None:
                return proc_action, "进程规则：%s" % proc_name
            if dom_action is not None:
                return dom_action, "域名规则：.%s" % dom_suf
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


_WAKE_MSG_NAME = "SmartRouteShowWindow"
_wake_msg_id = [0]


def _register_window_message(name):
    """注册跨进程一致的窗口消息 ID（同名返回同一个值）；失败返回 0"""
    if not IS_WIN:
        return 0
    try:
        u = ctypes.windll.user32
        u.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        u.RegisterWindowMessageW.restype = wintypes.UINT
        return int(u.RegisterWindowMessageW(str(name)) or 0)
    except Exception:
        return 0


def _wake_message_id():
    if not _wake_msg_id[0]:
        _wake_msg_id[0] = _register_window_message(_WAKE_MSG_NAME)
    return _wake_msg_id[0]


def wake_existing_instance():
    """已有实例在运行时，通知它把主窗口显示出来（而不是让新进程静默退出）。
    旧版本实例没有处理这条消息，通知会落空。"""
    if not IS_WIN:
        return False
    msg = _wake_message_id()
    if not msg:
        return False
    try:
        u = ctypes.windll.user32
        u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT,
                                   wintypes.WPARAM, wintypes.LPARAM]
        u.PostMessageW.restype = wintypes.BOOL
        posted = False
        # 已有实例刚启动、窗口过程还没装好时前几次通知会丢，短时间内多发几次
        for _ in range(8):
            if u.PostMessageW(0xFFFF, msg, 0, 0):  # HWND_BROADCAST
                posted = True
            time.sleep(0.2)
        return posted
    except Exception:
        return False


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
    try:
        stop_share_server()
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
    keys = ("process_rules", "domain_rules", "upstream", "core", "listen", "default", "share")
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
# 局域网文件共享（手机 / 平板 / 局域网电脑，浏览器直接互传）
#   - 服务只监听 0.0.0.0:<端口>，只在当前局域网可见，不经过外网
#   - 网页端自带文件列表、搜索、下载（支持分段续传）、拖拽上传进度
#   - 可选访问口令（Cookie 鉴权），可选是否允许上传
# ============================================================
DEFAULT_SHARE_PORT = 8666
SHARE_SERVER = None
SHARE_PORT = DEFAULT_SHARE_PORT
SHARE_STATS = {"downloads": 0, "uploads": 0, "sent": 0, "recv": 0, "started": 0}
SHARE_STATS_LOCK = threading.Lock()
SHARE_REV = [0]          # 文件列表版本号：上传 / 添加 / 删除后 +1，界面据此自动刷新
SHARE_MAX_UPLOAD = 16 * 1024 * 1024 * 1024   # 单文件上限 16 GB


def share_cfg():
    """局域网文件共享配置（rules.json 的 share 段）"""
    s = RULES.get("share")
    if not isinstance(s, dict):
        s = {}
        RULES["share"] = s
    s.setdefault("enabled", False)
    s.setdefault("port", DEFAULT_SHARE_PORT)
    s.setdefault("dir", "")
    s.setdefault("allow_upload", False)
    s.setdefault("pin", "")
    return s


def share_dir():
    """共享文件夹（没设置就用程序目录下的「共享文件」，不存在时自动创建）"""
    raw = str(share_cfg().get("dir") or "").strip()
    d = Path(raw) if raw else (BASE / "共享文件")
    try:
        d.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    return d


def share_port():
    try:
        p = int(share_cfg().get("port") or DEFAULT_SHARE_PORT)
    except Exception:
        return DEFAULT_SHARE_PORT
    return p if 1 <= p <= 65535 else DEFAULT_SHARE_PORT


def _fmt_size(n):
    """字节数转成易读的大小（B / KB / MB / GB / TB）"""
    try:
        v = float(n)
    except Exception:
        return "0 B"
    if v < 1024:
        return "%d B" % int(v)
    for unit in ("KB", "MB", "GB", "TB"):
        v /= 1024.0
        if v < 1024 or unit == "TB":
            return ("%.0f %s" if v >= 100 else "%.1f %s") % (v, unit)
    return "%.1f TB" % v


def lan_ipv4s():
    """本机可供局域网其它设备访问的 IPv4 地址，最常见的排前面"""
    ips = []
    # 1) UDP 套接字 connect 不真正发包，只让系统选出默认出口网卡地址
    for target in ("10.255.255.255", "192.168.1.1", "8.8.8.8"):
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.2)
            s.connect((target, 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254.") and ip not in ips:
                ips.append(ip)
        except Exception:
            pass
        finally:
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass
    # 2) 主机名反查，把多网卡（有线 / 无线 / 热点）的地址都收进来
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if (ip and not ip.startswith("127.") and not ip.startswith("169.254.")
                    and ip not in ips):
                ips.append(ip)
    except Exception:
        pass

    def _rank(ip):
        if ip.startswith("192.168."):
            return 0
        if ip.startswith("10."):
            return 1
        if ip.startswith("172."):
            return 2
        return 3

    ips.sort(key=_rank)
    return ips


def share_urls(port=None):
    """网页访问地址列表（第一项是首选地址；没有任何局域网地址时退回本机回环）"""
    if port is None:
        port = share_port()
        srv = globals().get("SHARE_SERVER")
        if srv is not None:
            try:
                port = int(srv.server_address[1])
            except Exception:
                pass
    ips = lan_ipv4s()
    if not ips:
        return ["http://127.0.0.1:%d/" % port]
    return ["http://%s:%d/" % (ip, port) for ip in ips]


def share_files(root=None):
    """列出共享文件夹里的文件（只列当前这一层，跳过隐藏文件和上传临时文件）"""
    d = Path(root) if root is not None else share_dir()
    out = []
    try:
        with os.scandir(str(d)) as it:
            for entry in it:
                name = entry.name
                if name.startswith("."):
                    continue
                try:
                    if not entry.is_file():
                        continue
                    st = entry.stat()
                except OSError:
                    continue
                out.append({"name": name, "size": int(st.st_size), "mtime": st.st_mtime})
    except Exception:
        pass
    out.sort(key=lambda x: (-x["mtime"], x["name"].lower()))
    return out


def _share_safe_name(name):
    """上传文件名清洗：只保留最后一段，去掉控制字符 / Windows 非法字符 / 保留设备名"""
    s = str(name or "").replace("\\", "/").split("/")[-1].strip()
    s = "".join(ch for ch in s if ord(ch) >= 32 and ch not in '<>:"|?*')
    s = s.rstrip(". ")
    if not s or s in (".", ".."):
        return ""
    stem, ext = os.path.splitext(s)
    if len(stem) > 150:
        stem = stem[:150]
    s = stem + ext[:24]
    base = (stem or "file").upper()
    if base in ("CON", "PRN", "AUX", "NUL") or (
            len(base) == 4 and base[:3] in ("COM", "LPT") and base[3].isdigit()):
        s = "_" + s
    return s


def _share_unique_path(directory, name):
    """同名文件自动编号：报告.pdf → 报告 (1).pdf"""
    d = Path(directory)
    stem, ext = os.path.splitext(name)
    target = d / name
    n = 1
    while target.exists():
        target = d / ("%s (%d)%s" % (stem, n, ext))
        n += 1
    return target


def _share_bump(key, amount=1):
    with SHARE_STATS_LOCK:
        SHARE_STATS[key] = SHARE_STATS.get(key, 0) + int(amount)


def _share_token(pin):
    """口令对应的 Cookie 令牌（改口令后旧令牌立即失效）"""
    return hashlib.sha256(("smartroute-file-share:" + str(pin)).encode("utf-8")).hexdigest()[:32]


# ---------- 分享对象：按 IP + 名称锁定设备（无需口令的直接分享） ----------
def _valid_ipv4(text):
    try:
        ipaddress.IPv4Address(str(text).strip())
        return True
    except Exception:
        return False


def share_device():
    """分享对象设置：{"locked", "ip", "name", "brand", "kind", "adb_port"}（rules.json 的 share.device）"""
    s = share_cfg()
    d = s.get("device")
    if not isinstance(d, dict):
        d = {}
        s["device"] = d
    d.setdefault("locked", False)
    d.setdefault("ip", "")
    d.setdefault("name", "")
    d.setdefault("brand", "")
    d.setdefault("kind", "")
    d.setdefault("adb_port", 0)
    return d


def share_device_ip():
    """当前锁定的设备 IP；未锁定或 IP 无效时返回空串"""
    d = share_device()
    if not d.get("locked"):
        return ""
    ip = str(d.get("ip") or "").strip()
    return ip if _valid_ipv4(ip) else ""


def share_device_name():
    """锁定的设备显示名：真名 > 品牌设备（如「小米设备」）> 设备 + IP 尾段"""
    d = share_device()
    return share_device_label(d.get("name"), d.get("brand"), d.get("kind"), d.get("ip"))


# 一加机型代码 -> 叫得响的名字（UA 里只有 KB2000 这类代号时翻译成「一加 8T」）
_MODEL_NAMES = {
    "AC2001": "一加 Nord", "AC2003": "一加 Nord", "BE2011": "一加 Nord N100", "BE2012": "一加 Nord N100",
    "BE2013": "一加 Nord N100", "BE2015": "一加 Nord N100", "BE2025": "一加 Nord N10", "BE2026": "一加 Nord N10",
    "BE2028": "一加 Nord N10", "BE2029": "一加 Nord N10", "CPH2381": "一加 Nord CE 2 Lite", "CPH2389": "一加 Nord N300",
    "CPH2399": "一加 Nord 2T", "CPH2401": "一加 Nord 2T", "CPH2409": "一加 Nord CE 2 Lite", "CPH2411": "一加 10R Endurance",
    "CPH2413": "一加 10T", "CPH2415": "一加 10T", "CPH2417": "一加 10T", "CPH2419": "一加 10T",
    "CPH2423": "一加 10R", "CPH2447": "一加 11", "CPH2449": "一加 11", "CPH2451": "一加 11",
    "CPH2459": "一加 Nord N20", "CPH2465": "一加 Nord CE 3 Lite", "CPH2467": "一加 Nord CE 3 Lite", "CPH2469": "一加 Nord 20 SE",
    "CPH2487": "一加 11R", "CPH2491": "一加 Nord 3", "CPH2493": "一加 Nord 3", "CPH2513": "一加 Nord N30",
    "CPH2515": "一加 Nord N30", "CPH2551": "一加 Open", "CPH2569": "一加 Nord CE 3", "CPH2573": "一加 12",
    "CPH2581": "一加 12", "CPH2583": "一加 12", "CPH2585": "一加 12R", "CPH2605": "一加 Nord N30 SE",
    "CPH2609": "一加 12R", "CPH2611": "一加 12R", "CPH2613": "一加 Nord CE 4", "CPH2619": "一加 Nord CE 4 Lite",
    "CPH2621": "一加 Nord CE 4 Lite", "CPH2645": "一加 13R", "CPH2647": "一加 13R", "CPH2649": "一加 13",
    "CPH2653": "一加 13", "CPH2655": "一加 13", "CPH2661": "一加 Nord 4", "CPH2663": "一加 Nord 4",
    "CPH2691": "一加 13R", "CPH2707": "一加 Nord 5", "CPH2709": "一加 Nord 5", "CPH2717": "一加 Nord CE 5",
    "CPH2719": "一加 Nord CE 5", "CPH2723": "一加 13s", "DE2117": "一加 Nord N200", "DE2118": "一加 Nord N200",
    "DN2101": "一加 Nord 2", "DN2103": "一加 Nord 2", "EB2101": "一加 Nord CE", "EB2103": "一加 Nord CE",
    "GM1900": "一加 7", "GM1901": "一加 7", "GM1903": "一加 7", "GM1905": "一加 7",
    "GM1910": "一加 7 Pro", "GM1911": "一加 7 Pro", "GM1913": "一加 7 Pro", "GM1915": "一加 7 Pro",
    "GM1917": "一加 7 Pro", "GM1920": "一加 7 Pro 5G", "GM1925": "一加 7 Pro 5G", "GN2200": "一加 Nord N20",
    "HD1900": "一加 7T", "HD1901": "一加 7T", "HD1903": "一加 7T", "HD1905": "一加 7T",
    "HD1907": "一加 7T", "HD1910": "一加 7T Pro", "HD1911": "一加 7T Pro", "HD1913": "一加 7T Pro",
    "HD1925": "一加 7T Pro 5G", "IN2010": "一加 8", "IN2011": "一加 8", "IN2013": "一加 8",
    "IN2015": "一加 8", "IN2017": "一加 8", "IN2019": "一加 8", "IN2020": "一加 8 Pro",
    "IN2021": "一加 8 Pro", "IN2023": "一加 8 Pro", "IN2025": "一加 8 Pro", "IV2201": "一加 Nord CE 2",
    "KB2000": "一加 8T", "KB2001": "一加 8T", "KB2003": "一加 8T", "KB2005": "一加 8T",
    "KB2007": "一加 8T+", "LE2100": "一加 9R", "LE2101": "一加 9R", "LE2110": "一加 9",
    "LE2111": "一加 9", "LE2113": "一加 9", "LE2115": "一加 9", "LE2117": "一加 9",
    "LE2119": "一加 9", "LE2120": "一加 9 Pro", "LE2121": "一加 9 Pro", "LE2123": "一加 9 Pro",
    "LE2125": "一加 9 Pro", "LE2127": "一加 9 Pro", "MT2110": "一加 9RT", "MT2111": "一加 9RT",
    "NE2210": "一加 10 Pro", "NE2211": "一加 10 Pro", "NE2213": "一加 10 Pro", "NE2215": "一加 10 Pro",
    "NE2217": "一加 10 Pro", "ONE A0001": "一加 1", "ONE A1001": "一加 1", "ONE A2001": "一加 2",
    "ONE A2003": "一加 2", "ONE A2005": "一加 2", "ONE E1000": "一加 X", "ONE E1001": "一加 X",
    "ONE E1003": "一加 X", "ONE E1005": "一加 X", "ONEPLUS A3000": "一加 3", "ONEPLUS A3003": "一加 3",
    "ONEPLUS A3010": "一加 3T", "ONEPLUS A3013": "一加 3T", "ONEPLUS A5000": "一加 5", "ONEPLUS A5010": "一加 5T",
    "ONEPLUS A6000": "一加 6", "ONEPLUS A6003": "一加 6", "ONEPLUS A6010": "一加 6T", "ONEPLUS A6013": "一加 6T",
    "OPBBE221": "一加 Nord Watch", "OPD2203": "一加 Pad (2023)", "OPD2304": "一加 Pad Go LTE", "OPD2305": "一加 Pad Go Wi-Fi",
    "OPD2403": "一加 Pad 2", "OPD2404": "一加 Pad Pro", "OPD2407": "一加 Pad (2024)", "OPD2413": "一加 Pad 2 Pro",
    "OPD2415": "一加 Pad 3", "OPWW234": "一加 Watch 2 (China)", "OPWWE231": "一加 Watch 2 (Global)", "OPWWE234": "一加 Watch 2R",
    "OPWWE251": "一加 Watch 3 (Global)", "PGKM10": "一加 Ace", "PGP110": "一加 Ace Pro", "PGZ110": "一加 Ace Race",
    "PHB110": "一加 11", "PHK110": "一加 Ace 2", "PHP110": "一加 Ace 2V", "PJA110": "一加 Ace 2 Pro",
    "PJD110": "一加 12", "PJE110": "一加 Ace 3", "PJF110": "一加 Ace 3V", "PJX110": "一加 Ace 3 Pro",
    "PJZ110": "一加 13", "PKG110": "一加 Ace 5", "PKR110": "一加 Ace 5 Pro", "PKX110": "一加 13T",
    "PLC110": "一加 Ace 5 Ultra", "PLF110": "一加 Ace 5 Race", "W101IN": "一加 Band", "W301CN": "一加 Watch",
    "W301GB": "一加 Watch", "W501CN": "一加 Watch Cobalt Limited Edition (China)",
}


def _model_display(code):
    """把 UA 里的机型代码翻成叫得响的名字（如 KB2000 -> 一加 8T；英文界面 OnePlus 8T）"""
    code = str(code or "").strip().upper()
    name = _MODEL_NAMES.get(code, "")
    if not name:
        return ""
    if LANG[0] == "en" and name.startswith("一加"):
        return "OnePlus" + name[2:]
    return name


def parse_device_ua(ua):
    """从浏览器 User-Agent 里认出设备称呼，用于给设备自动起名"""
    ua = str(ua or "")
    if not ua:
        return ""
    low = ua.lower()
    harmony = ("harmonyos" in low or "openharmony" in low)
    m = re.search(r"android\s+([0-9.]+)\s*;\s*([^;)]+)", ua, re.I)
    model, ver, frozen = "", "", False
    if m:
        ver = m.group(1).strip()
        cand = re.sub(r"\s*build/.*$", "", m.group(2), flags=re.I).strip()
        cu = cand.upper()
        if cand and cu not in ("K", "WV", "MOBILE", "U", "W", "WIFI", "TABLET"):
            model = cand[:32]
        elif cu == "K":
            # 新版 Chrome 精简 UA：机型被抹成 K、Android 版本固定写 10，只剩「是台安卓手机」这个信息
            frozen = True
    if harmony:
        if model:
            return "%s · 鸿蒙" % (_model_display(model) or model)
        return "HarmonyOS device" if LANG[0] == "en" else "鸿蒙设备"
    if model:
        return "%s · Android %s" % (_model_display(model) or model, ver)
    if m:
        if frozen or (ver == "10" and "chrome/" in low):
            return "Android phone" if LANG[0] == "en" else "安卓手机"
        return "Android %s" % ver
    if "iphone" in low:
        return "iPhone"
    if "ipad" in low:
        return "iPad"
    if "windows" in low:
        return "Windows 电脑"
    if "macintosh" in low or "mac os x" in low:
        return "Mac"
    if "linux" in low:
        return "Linux 电脑"
    return ""


def _ua_rank(name):
    """UA 识别名的具体程度：0 空 / 1 泛化（安卓手机、Windows 电脑）/ 2 具体型号"""
    name = str(name or "").strip()
    if not name:
        return 0
    return 2 if _ua_name_specific(name) else 1


def _better_ua_name(old, new):
    """同一台设备先后报来两个 UA 名：留更具体的那个（同级别用新的）"""
    old, new = str(old or "").strip(), str(new or "").strip()
    if not new:
        return old
    if not old:
        return new
    return new if _ua_rank(new) >= _ua_rank(old) else old


def share_seen():
    """最近访问过分享页的设备识别名：{ip: 名字}（rules.json 的 share.seen）"""
    s = share_cfg()
    d = s.get("seen")
    if not isinstance(d, dict):
        d = {}
        s["seen"] = d
    return d


def share_seen_mac():
    """按 MAC 记的来访设备识别名：{mac: 名字}（手机随机 MAC 在同一 Wi‑Fi 下不变，IP 变了也认得出）"""
    s = share_cfg()
    d = s.get("seen_mac")
    if not isinstance(d, dict):
        d = {}
        s["seen_mac"] = d
    return d


def record_share_visitor(ip, ua):
    """设备打开分享页时记下它 UA 里的型号名（扫描时即使连不上 adb 也能显示名字）。
    泛化名（安卓手机 / Windows 电脑）不会盖掉之前记下的具体型号。"""
    ip = str(ip or "").strip()
    nm = parse_device_ua(ua)
    if not ip or not nm:
        return ""
    seen = share_seen()
    best = _better_ua_name(seen.get(ip, ""), nm)
    changed = False
    if seen.get(ip) != best:
        seen[ip] = best[:40]
        while len(seen) > 80:
            seen.pop(next(iter(seen)), None)
        changed = True
    try:
        mac = str(_arp_table().get(ip, "") or "").strip().lower()
    except Exception:
        mac = ""
    if mac:
        sm = share_seen_mac()
        best_mac = _better_ua_name(sm.get(mac, ""), nm)
        if sm.get(mac) != best_mac:
            sm[mac] = best_mac[:40]
            while len(sm) > 80:
                sm.pop(next(iter(sm)), None)
            changed = True
    if changed:
        save_rules_quiet()
    return best[:40]


def share_ip_allowed(ip, local_ips=None):
    """来源 IP 能不能访问共享：未锁定全部放行；锁定后只有锁定设备 + 本机放行"""
    locked = share_device_ip()
    if not locked:
        return True
    ip = str(ip or "").strip()
    if not ip:
        return False
    if ip == locked:
        return True
    if ip.startswith("127.") or ip in ("::1", "localhost"):
        return True
    if local_ips is None:
        local_ips = lan_ipv4s()
    return ip in local_ips


def set_share_lock(ip, name="", adb_port=0, brand="", kind=""):
    """把分享对象锁定到指定设备（IP + 名称/品牌/类型）；IP 不合法抛 ValueError"""
    ip = str(ip or "").strip()
    if not _valid_ipv4(ip) or ip.startswith("127.") or ip.startswith("0."):
        raise ValueError("IP 地址格式不对（请填写局域网地址，例如 192.168.1.23）")
    d = share_device()
    d["locked"] = True
    d["ip"] = ip
    d["name"] = str(name or "").strip()[:40]
    d["brand"] = str(brand or "").strip()[:20]
    d["kind"] = str(kind or "").strip()[:12]
    try:
        d["adb_port"] = int(adb_port) if adb_port else 0
    except Exception:
        d["adb_port"] = 0
    return d


def clear_share_lock():
    d = share_device()
    d["locked"] = False
    d["ip"] = ""
    d["name"] = ""
    d["brand"] = ""
    d["kind"] = ""
    d["adb_port"] = 0
    return d


# 常见品牌 MAC 前缀（IEEE OUI，取自 Wireshark manuf），扫不出名字时用来兜底显示「小米设备」等
_OUI_GROUPS = {
    "一加": (
        "2ca7ef 30bb7d 4801c5 487412 4c4fee 5c17cf 64a2f9 6c6016 78edbc 7cf0e5 8c64a2 94652d "
        "946a7c 9809cf a091a2 ac5fea acc048 acd618 c0eefb d0497c e44122 "
    ),
    "realme": (
        "0c9043 0ce67c 1082d7 10f605 1cd107 20cd6e 4044fd 444687 448c00 480286 489be0 549a8f "
        "5885a2 5885e9 5ca06c 60c7be 64ca80 702804 705e55 7cb073 7cfad6 802a13 80b82a 80e769 "
        "84e9c1 88ae35 8c938b 90df7d 948ac6 98acef 9c6b72 a4ccb9 a4cf03 a8ef5f ac3971 acc9ff "
        "b06e72 b0a187 b43161 b4b650 b88f27 bc2def c04327 c4df39 c816da c89bd7 c8a4cd d028ba "
        "d05afd d097fe d47a97 d4d7cf e04c12 e46a35 e48c73 e4b503 f0625a f4d7e4 f85e0b f8ad24 "
        "fc07cd fc2a46 fcd202 fcd96b "
    ),
    "OPPO": (
        "0022de 00cae0 042405 04dbd9 084acf 08dd03 0c938f 0cbd75 1016b1 1071fa 14472d 145cda "
        "145e69 149bf3 14c697 18d0c5 18d717 1c0219 1c427d 1c48ce 1c77f6 1cc3eb 1cddea 2064cb "
        "206d9a 20826a 2406aa 24753a 2475b3 2479f3 2c5bb8 2c5d34 2ca9f0 2cfc8b 301aba 304f00 "
        "306df9 307f10 308454 30e7bc 34479a 38295a 386f6b 388abe 38e563 3c32b9 3c75de 3cf591 "
        "408c1f 40b607 440444 4466fc 44aeab 44feef 4829d6 483543 4877bd 4883b4 489507 48c461 "
        "4c189a 4c1a3d 4c50f1 4c6f9c 4c92d2 4ceaae 50056e 5029f5 503cea 50874d 540e58 541fcd "
        "5464bc 546706 5843ab 587a6a 58c6f0 58d697 5c1648 5c666c 6007c4 602101 60d4e9 6885a4 "
        "68fcb6 6c5c14 6cd71f 70dda8 748669 748fbf 74d558 74e147 74ef4b 7836cc 786cab 7c6b9c "
        "7c90e9 846fce 8803e9 885a06 88684b 88d50c 8c0ee3 8c3401 909412 9454ce 9497ae 94d029 "
        "986f60 9c0cdf 9c5f5a 9c7403 9caa5d 9cf531 9cfb77 a01217 a09347 a0941a a40f98 a41232 "
        "a43d78 a4c939 a4f05e a81b5a a888ce a89892 a8c56f ac45ca ac7352 ac764c ac7a94 acc4bd "
        "b04692 b0aa36 b0b5c3 b0c952 b0f079 b4205b b457e6 b49a7d b4a5ac b4cb57 b83765 b8c74a "
        "b8c9b5 bc3aea bc64d9 bce8fa c02e25 c02fcd c09f05 c0ede5 c440f6 c4e1a1 c4e39f c4fe5b "
        "c8f230 cc2d83 cc98ef d020dd d41a3f d4503f d467d3 d4bafa d81edd d860c5 dc5583 dc6dcd "
        "dca956 dcb4ca e0426d e40cfd e433ae e44097 e44790 e4936a e4c483 e4e26c e868b1 e8bba8 "
        "ec01ee ec2f90 ec51bc ecf342 f06728 f06d78 f079e8 f4d620 f80c9a f8c4ae f8c4fa fc041c "
        "fca5d0 "
    ),
    "vivo": (
        "009cc0 041fb8 0823b2 087f98 08b3af 08fa79 0c20d3 0c6046 101212 10bc97 10f681 14dd9c "
        "1802ae 180403 18e29f 18e777 1c112f 1c7a43 1c7acf 1cbab8 1cda27 20311c 203b69 205d47 "
        "206bd5 207454 20a366 20e46f 20f77c 242361 2482ca 283166 28a53f 28be43 28d555 28faa0 "
        "2c4881 2c9d65 2cffee 3041db 309435 30afce 340557 341530 34e911 38384b 3839cd 386ea2 "
        "3c86d1 3ca2c3 3ca348 3ca581 3ca616 3ca80a 3cb6b7 3cffdd 4045a0 405846 444a4c 449ef9 "
        "44fb76 488764 488ae8 4c9992 4cc00a 50e7b7 540e2d 541149 5419c8 5c1cb9 6091f3 642c0f "
        "64447b 64ec65 68628a 6c1ed7 6c24a6 6c40e8 6cc36a 6cd199 6cd94c 70357b 7047e9 70788b "
        "708f47 70b7aa 70d923 743357 7478de 74c530 7834fd 7cc518 808a8b 80bf21 88548e 886ab1 "
        "88f7bf 8c49b6 8c6794 8cdf2c 8ce042 904c02 90adf7 90c54a 90d473 94147a 9431cb 946372 "
        "982f86 987ee3 98c8b8 9c8281 9ca5c0 9ce82b 9cfbd5 a022de a490ce a80556 a81306 a86f36 "
        "ac401e b03366 b40fb3 b46e10 b49d6b b80716 b8d43e bc239f bc2f3d bc3ecb bc9829 c04754 "
        "c46699 c4abb2 cc812a d096ea d09cae d463de d498b9 d4bbc8 d4cbcc d4ecab d80e29 d84a83 "
        "d8a315 dc1ac5 dc2d04 dc31d1 dc8c1b e013b5 e0ddc0 e441d4 e45768 e45aa2 e49652 e4f1d4 "
        "ec2150 ec7d11 ecdf3a f01b6c f42981 f463fc f470ab f4b7b3 f4bbc7 f834e5 f8e7a0 fc1a11 "
        "fc1d2a fcabd0 fcbe7b "
    ),
    "荣耀": (
        "00a307 047975 0884fb 08e021 0cb789 0cb983 1461a4 1cc992 2004f3 24aecc 281293 2844f4 "
        "2cb301 344a86 3486da 386504 40d4f6 449046 48bda7 48c1ee 48fae8 504877 54eae1 60d4af "
        "60f04d 6858a0 68a7b4 68f0b5 70a6bd 70a703 745c2e 782f02 78e61c 802af6 84016e 84a1b7 "
        "90ffd6 9432c1 94f6f2 989e85 98bedc 9c0567 9cea97 a06974 a09a0c a0fb83 a8ed69 ace606 "
        "b08101 b4b853 b80c68 b8b1ea bc0023 bc5e91 c0280b c05724 c89bad cc6200 ccfa95 d8ad49 "
        "dca281 e42761 ec5382 ec6488 f4a9a7 fc8417 "
    ),
    "华为": (
        "001882 001e10 0022a1 002568 00259e 002ec7 0034fe 003de1 003ec4 00464b 004b0d 004f1a "
        "00566d 005a13 006151 006619 00664b 00682b 006b6f 008320 008a55 0094ec 00991d 009acd "
        "00a45f 00a91d 00add5 00bb1c 00be3b 00cc05 00d8a2 00e0fc 00e12f 00e406 00f5fd 00f7ad "
        "00f81c 00f952 04021f 041471 041892 0425c5 042758 04331f 043389 04495d 044a6c 044bb1 "
        "044f4c 0455b8 0463d0 04749e 047503 047970 047aae 04801a 04885f 048c16 048c9a 04958e "
        "049fca 04a81c 04b0e7 04ba1c 04bd70 04be58 04c06f 04c1d8 04caed 04ccbc 04d3b5 04e795 "
        "04f03e 04f169 04f352 04f938 04fe8d 04ff08 080205 0816e3 0819a6 081afd 0823c6 08276b "
        "082e36 082fe9 08318b 0831a4 084f0a 085104 085c1b 086361 086e9c 087073 08798c 087a4c "
        "087c43 089356 0894ec 089e84 08a842 08b3d6 08c021 08c06c 08d945 08dd82 08e7e5 08e84f "
        "08ebf6 08f458 08f679 08fa28 08fd58 0c07f3 0c0ecb 0c1773 0c184e 0c238d 0c2c54 0c2e57 "
        "0c2fd1 0c31dc 0c37dc 0c41e9 0c45ba 0c4f9b 0c6743 0c704a 0c8306 0c839a 0c8408 0c8ba2 "
        "0c8fff 0c96bf 0cb527 0cb5b3 0cb787 0cb78e 0cb7ec 0cbef1 0cc6cc 0cd6bd 0ce4a0 0ce5b5 "
        "0ce623 0cfc18 100177 100d8c 101b54 102407 10321d 10327e 103b54 104400 104780 10490e "
        "105172 1052bd 105ddc 1067a3 107100 1086f4 1088d3 108ffe 1094ef 109d7a 10a30f 10a4da "
        "10ac64 10b1f8 10bc36 10c172 10c3ab 10c61f 10cd54 10da49 10e953 10fc33 140338 1409dc "
        "1413fb 14230a 143004 143b51 143cc3 144658 144920 1449c5 145120 145594 14563a 14579f "
        "145ebc 145f94 14656a 147740 1489cb 148c4a 149aa3 149d09 14a0f8 14a32f 14a3b4 14a51a "
        "14ab02 14b903 14b968 14d11f 14d169 14d1d4 14dab9 14de39 14eb08 14fb70 18022d 180bd0 "
        "182a57 183386 183cb7 183d5e 185644 18703b 189e2c 18aa0f 18b657 18bb1c 18bb41 18c007 "
        "18c58a 18cf24 18d276 18d6dd 18d98f 18ded7 18e91d 1c0eaf 1c1386 1c13fa 1c151f 1c1d67 "
        "1c1ff1 1c20db 1c32ac 1c3cd4 1c3d2f 1c42c2 1c4363 1c472f 1c599b 1c627e 1c6758 1c7055 "
        "1c73e2 1c7f2c 1c8e5c 1c99db 1ca681 1caecb 1cb46c 1cb796 1ce504 1ce639 1ce6ad 1cf42b "
        "1cfc2a 1cffad 2008ed 200bc7 2014c4 201e1d 20283e 202bc1 203db2 205383 2054fa 205e64 "
        "20658e 206bf4 2087ec 208c86 209bdd 20a200 20a680 20a766 20a8bf 20ab48 20aeb6 20c2b0 "
        "20da22 20dcfd 20df73 20e525 20f17c 20f3a3 20ff0c 2400ba 24016f 240995 241551 24166d "
        "241ae6 241fa0 2426d6 2427e5 2429b0 242e02 2430f8 243154 243faa 244427 24456b 2446e4 "
        "244885 244bf1 244c07 245cc5 245f9f 246078 2462c6 24649f 2469a5 246c60 246f8c 247645 "
        "247755 247f3c 2481c7 2491bb 249745 249eab 24a487 24a52c 24a799 24bcf8 24da33 24dbac "
        "24deeb 24df6a 24e29d 24e9ca 24ea9b 24ebed 24f603 24fb65 2811ec 281709 281dfb 28221e "
        "282b96 282cc4 283152 2831f8 283334 28353a 2836f0 283ce4 2841c6 2841ec 2845ac 2848e7 "
        "284e44 28534e 285471 285fdb 2864b0 2868d2 286ed4 287ab4 28808a 2896b0 289e97 28a6db "
        "28a9ae 28b448 28c039 28d3ea 28d6ec 28dcc3 28dee5 28e34e 28e5b0 28fbae 2c0786 2c08b4 "
        "2c0bab 2c0d27 2c15d9 2c1a01 2c2080 2c2768 2c36f2 2c3a91 2c3ab1 2c52af 2c55d3 2c58e8 "
        "2c63a1 2c693e 2c780e 2c9452 2c97b1 2c9d1e 2ca042 2ca797 2ca79e 2cab00 2cb68f 2cb7a1 "
        "2cc546 2cc8f5 2ccf58 2ce2d9 2ceb66 2ceca6 2ced89 2cedb0 2cf06a 2cf295 2cfbd2 3005c8 "
        "301984 30294b 3035c5 3037b3 304596 30499e 304e1b 3061a2 3066d0 307496 307a05 307c4a "
        "308730 3089a6 308af7 308dd4 308ecf 309610 30963b 309e62 30a1fa 30a2c2 30a30f 30a998 "
        "30aae4 30c50f 30d17e 30d4e2 30e396 30e4d8 30e98e 30eb15 30f335 30fbb8 30fd65 30fffd "
        "3400a3 340a98 3410d0 3412f9 341e64 341e6b 342601 342912 342eb6 343638 343da9 3446ec "
        "344ee2 345184 345840 346679 346ac2 346bd3 346e68 347146 347916 347e00 3483d5 348a3b "
        "349671 34a137 34a2a2 34a8a0 34b20a 34b354 34cdbe 34d693 34efd7 34f5d7 34fff3 380fad "
        "382028 3822f4 38378b 38396c 383fe8 3847bc 384c4f 384dd2 385247 386eb2 3870f2 38736e "
        "38881e 389052 3898e9 38a44b 38b3f7 38bc01 38d09c 38eb47 38f195 38f7f1 38f889 38fb14 "
        "38fc34 3a72c2 3c058e 3c13bb 3c15fb 3c240a 3c306f 3c366a 3c381f 3c4711 3c4ac9 3c5447 "
        "3c59c0 3c65d1 3c678c 3c7787 3c7843 3c869a 3c90e0 3c93f4 3c9bc6 3c9d56 3ca161 3ca37e "
        "3ca916 3cb233 3cb922 3cc03e 3cc5c7 3ccd5d 3cdfbd 3ce824 3cef11 3cf692 3cf808 3cfa43 "
        "3cfa80 3cffd8 400634 40090c 400eb9 4014ad 401cd4 4024d2 402641 403b7b 40410d 4044ce "
        "4045c4 404d8e 404f42 406768 406f27 4076a9 407d0f 408edf 40a654 40b15c 40b6e7 40b70e "
        "40c3bc 40cba8 40dca5 40eb21 40ee6d 40eedd 44004d 4405b8 4409c6 440c4b 44227c 44272e "
        "44303f 44321d 4455b1 4455c4 4459e3 446747 446a2e 446ee5 447654 447831 4482e5 449bc1 "
        "449f46 44a038 44a191 44ae44 44b3c5 44be0b 44c346 44c3b6 44c532 44c7fc 44d791 44dbbe "
        "44e59b 44e968 480031 480234 4805e2 481258 48128f 4825f3 4827c5 482cd0 482fd7 4831db "
        "483584 483871 483c0c 483fe9 48435a 4846fb 48474b 484982 484996 484c29 484c86 485702 "
        "486276 486345 48706f 487b6b 4882df 488c63 488eef 48a516 48ad08 48b25d 48bd4a 48cdd3 "
        "48cfa9 48d539 48db50 48dc2d 48ef61 48f7bc 48f8db 48fc07 48fd8e 4c1fcc 4c2b3b 4c2fd7 "
        "4c3ce2 4c48d4 4c5077 4c5499 4c617e 4c631b 4c63ad 4c64c9 4c889e 4c8bef 4c8d53 4cae13 "
        "4caf8e 4cb087 4cb16c 4cca95 4ccbea 4cd0cb 4cd0dd 4cd1a1 4cd629 4cde48 4ce65e 4cf475 "
        "4cf55b 4cf95d 4cfb45 50016b 5001d9 5004b8 500b23 500b26 5014bd 5014c1 501d93 5021ec "
        "5025fe 502873 503f50 504172 50464a 504b9e 50586f 505dac 506382 506391 5066e5 50680a "
        "5068ac 506f77 5078b0 5089d1 508a7f 508d62 508d9e 5093ce 509546 509a88 509f27 50a1f3 "
        "50a72b 50a75b 50acb9 50f7ed 50f958 540295 540764 540df9 540e30 54102e 5412cb 541310 "
        "54211d 542259 542369 5425ea 542618 542f2b 5434ef 5439df 544387 54443b 54511b 545284 "
        "5455d5 545618 545925 54606d 546990 5471dd 54735a 548998 549209 54a51b 54a637 54a6db "
        "54b121 54bad6 54c480 54cf8d 54d9c6 54dd21 54e15b 54ef43 54f294 54f607 54f6e2 581f28 "
        "581f8e 582575 582af7 58355d 5856c2 58605f 5873d1 587f66 588336 58879f 589351 5894ae "
        "58957e 58abfb 58ae2b 58aea8 58b18f 58bad4 58be72 58d061 58d759 58f2fc 58f8d7 58f987 "
        "58fb3e 5c0339 5c07a6 5c0979 5c0b3b 5c167d 5c1720 5c4879 5c4ca9 5c546d 5c5ebb 5c6117 "
        "5c647a 5c7075 5c78f8 5c7d5e 5c8505 5c9157 5c9aa1 5ca86a 5cb00a 5cb395 5cb43e 5cbd9a "
        "5cc0a0 5cc1f2 5cc307 5cc787 5cd89e 5ce747 5ce883 5cf96a 6001b1 600810 60109e 60123c "
        "60183a 601f56 602e20 6030b3 603d29 604de1 604f5b 605355 605375 6056b1 605e4f 605faa "
        "6079c9 607ecd 608306 608334 609147 6096a4 609bb4 60a2c6 60a6c5 60a751 60aaef 60b0e8 "
        "60bbeb 60bd83 60ce41 60d755 60de44 60de94 60def3 60e701 60f18a 60fa9d 64078c 6413ab "
        "6416f0 642315 642753 6429ff 642cac 642e41 642f1c 643e0a 643e8c 6451f4 6453e0 645e10 "
        "646140 6467cd 646d4e 646d6c 647924 64876c 64a198 64a28a 64a651 64a963 64b0e8 64bc43 "
        "64bf6b 64c394 64d562 64d7c0 64f705 64f81c 681324 681bef 6822e5 683045 684571 684983 "
        "684aae 684c25 686372 6881e0 6889c1 688f84 68951b 68962e 689b43 689e6a 68a03e 68a0f6 "
        "68a46a 68a828 68b5e3 68cc6e 68d927 68e209 68f543 6c028c 6c047a 6c06d6 6c146e 6c1632 "
        "6c1a75 6c1d2c 6c2636 6c3491 6c41de 6c442a 6c51bf 6c51e4 6c558d 6c60d0 6c67ef 6c6c0f "
        "6c71d2 6c7637 6c77f0 6c7f49 6c8243 6cb4fd 6cb749 6cb7e2 6cd1e5 6cd63f 6cd704 6ce874 "
        "6cebb6 70192f 702f35 7040ff 704698 704e6b 7054f5 7066b9 706e10 707013 7070d5 70723c "
        "707362 707990 707be8 707ce3 708a09 708cb6 7090b7 709ac4 709c45 70a8e3 70b51a 70be8e "
        "70c7f2 70d313 70ddef 70e997 70eba5 70fd45 7400e8 740ae1 740cee 7422bb 742435 742869 "
        "74342b 743c24 74452d 744d6d 7450cd 745909 745aaa 7460fa 7463c2 747069 74872e 74882a "
        "748daa 749b89 749d8f 74a063 74a528 74a5e3 74a981 74b725 74b8a8 74c14f 74d21d 74d6e5 "
        "74e9bf 74f90f 74fc77 7804e3 7806c9 78078f 78084d 780e3e 781699 7817be 7818a8 781a32 "
        "781dba 782599 782b60 782dad 783409 7834b4 7845b3 7845dc 785773 785860 785b64 785c5e "
        "786256 786a89 787826 788371 7885f4 78966e 789f5b 789faa 78b46a 78b554 78b5f2 78c5f8 "
        "78c884 78cf2f 78cff9 78d752 78daaf 78dc87 78dd33 78e22c 78eb46 78f09b 78f557 78f5fd "
        "7c004d 7c0cfa 7c11cb 7c162a 7c1960 7c1ac0 7c1b93 7c1cf1 7c33f9 7c3626 7c3985 7c3d2b "
        "7c3e74 7c6097 7c669a 7c68b9 7c692b 7c73eb 7c7668 7c7d3d 7c852f 7c8931 7c942a 7c97e1 "
        "7ca177 7ca23e 7cb15d 7cb59f 7cc385 7cc882 7cd3e5 7cd9a0 7cdc73 7ce53f 800518 801382 "
        "8025d2 802ec3 802ede 8038bc 803c20 804126 804dcb 8054d9 806036 806933 806f1c 807039 "
        "80717a 807264 807d14 808426 80b575 80b686 80cc12 80cfa2 80d09b 80d4a5 80dace 80e1bf "
        "80f1a4 80fb06 80ff60 8415d3 8421f1 843cfc 843e92 8446fe 844765 845075 8454df 845b12 "
        "8464dd 8467e8 84716a 847637 8492e5 8493a0 849fb5 84a8e4 84a9c4 84ad58 84be52 84cc63 "
        "84d3d5 84d7de 84db64 84dba4 84dbac 84e986 84ee7f 84fe40 88108f 881196 881566 8815c5 "
        "8828b3 8836cf 883f27 883fd3 884033 88403b 884477 8853d4 8863c5 886639 8867dc 88693d "
        "886d2d 886eeb 887460 887477 8881b9 888603 88892f 888e68 888fa4 88a0be 88a2d7 88b4be "
        "88b899 88bcc1 88bfe4 88c227 88c6e8 88ce3f 88cefa 88cf98 88da04 88ddb8 88e056 88e3ab "
        "88f56e 88f6dc 88f872 8c054d 8c0572 8c0d76 8c0fc9 8c15c7 8c17b6 8c2114 8c2505 8c3446 "
        "8c34fd 8c426d 8c5ac1 8c5ebd 8c683a 8c6bdb 8c6d77 8c83e8 8c862a 8c8acd 8ca229 8ca2f5 "
        "8ca5cf 8ca96d 8cc9e9 8ce5ef 8cebc6 8cfadd 8cfd18 900117 900325 9006db 9016ba 90173f "
        "9017ac 9017c8 901c23 9025f2 902bd2 903fc3 903fea 904e2b 905e44 9064ad 90671c 9074f2 "
        "90808f 909497 909507 909838 90a57d 90a5af 90ba09 90c97e 90cc7a 90d733 90f644 90f970 "
        "90f9b7 9400b0 94049c 9408c7 940b19 940e6b 940ee7 9415b2 942453 942533 94261d 943589 "
        "9437f7 9440f3 944788 9449f6 945aea 946010 94772b 947af4 947d77 949010 949cbe 94a07d "
        "94a25d 94a4f9 94ad05 94b271 94ce0f 94cfb0 94d00d 94d2bc 94d54d 94dbda 94df34 94e300 "
        "94e4ba 94e7ea 94e7f3 94e9ee 94fe22 98045f 980709 980d51 981a35 98247b 982afd 982ff8 "
        "9835ed 983f60 9844ce 984874 984b06 9851fc 985207 98535f 985a98 986110 98751a 987eb5 "
        "98818a 98876c 98886c 989c57 989f1e 98a375 98ad1d 98b3ef 98c063 98c08a 98d3d7 98e7f5 "
        "98f083 98f3f6 9c0351 9c09ca 9c1d36 9c28ef 9c37f4 9c4929 9c52f8 9c5636 9c5766 9c61d7 "
        "9c69d1 9c713a 9c7370 9c741a 9c746f 9c7da3 9c823f 9c8e9c 9c9567 9c9774 9c9793 9c9e71 "
        "9ca118 9cb2b2 9cb2e8 9cbfcd 9cc172 9ccf61 9cdbaf 9cdf8a 9ce374 9cec61 a0086f a00a9a "
        "a00e98 a01c8d a031db a03679 a0406f a04147 a042d1 a0445c a04839 a057e3 a070b7 a07ce4 "
        "a0889d a08cf8 a08d16 a0a0dc a0a33b a0ad62 a0af12 a0c20d a0c926 a0d7a0 a0d807 a0de0f "
        "a0df15 a0f479 a0fac8 a400e2 a409b3 a416e7 a4178b a436fe a4373e a43828 a43b0e a44343 "
        "a44380 a446b4 a46c24 a46da4 a47174 a47952 a47aeb a47b1a a47cc9 a4933f a493ad a493fe "
        "a49947 a49b4f a4a46b a4aafe a4ac0f a4b61e a4ba76 a4bdc4 a4be2b a4c54e a4c64f a4c74b "
        "a4caa0 a4cbf6 a4dcbe a4dd58 a4fce7 a809b1 a80c63 a80de1 a82bcd a83512 a83759 a83b5c "
        "a83ed3 a84616 a8494d a85081 a85ae0 a86e4e a87971 a87c45 a87d12 a88940 a8aa7c a8b271 "
        "a8c092 a8c252 a8c407 a8c83a a8ca7b a8d081 a8d4e0 a8d601 a8e544 a8e978 a8f059 a8f07c "
        "a8f266 a8f5ac a8ffba ac075f ac2241 ac3184 ac3328 ac471b ac4e91 ac51ab ac5e14 ac6089 "
        "ac6175 ac6490 ac751d ac7e01 ac853d ac8ac7 ac8b32 ac8d34 ac9073 ac9232 ac936a ac9929 "
        "acb3b5 acbd70 acc5b4 accf85 acdcca ace011 ace215 ace342 ace87b aceaea acf970 acff6b "
        "b00875 b00b22 b01656 b0216f b02491 b02ee0 b03ace b042b7 b04502 b05508 b05a7b b05b67 "
        "b0735d b0761b b07adf b08900 b098bc b0995a b0a4f0 b0c38e b0c61c b0c787 b0cae7 b0ccfe "
        "b0d77e b0e17e b0e5ed b0eb57 b0ecdd b0fa8b b0fee5 b40931 b414e6 b41513 b41dc4 b42bb9 "
        "b43052 b43836 b4394c b43ae2 b44326 b44389 b454f2 b46142 b46e08 b476a4 b47b1a b48655 "
        "b48901 b49107 b4a10a b4a898 b4b055 b4c2f7 b4c3d9 b4cd27 b4d1f6 b4e5c5 b4f18c b4f49b "
        "b4f58e b4fbf9 b4ff98 b8005b b808d7 b80b9a b8145c b81d1f b81e9e b827c5 b82b68 b83c20 "
        "b85600 b85dc3 b85fb0 b8752e b87cd0 b87e40 b8857b b88e82 b89436 b89fcc b8bc1b b8c385 "
        "b8d4c3 b8d6f6 b8dae8 b8e3b1 bc1896 bc1ae4 bc1e85 bc25e0 bc2ef6 bc36f7 bc3d85 bc3f8f "
        "bc4c78 bc4ca0 bc620e bc68c3 bc7574 bc7670 bc76c5 bc7b72 bc7f7b bc89b6 bc901c bc9789 "
        "bc9930 bc9a53 bc9c31 bca0b9 bca231 bcb0e7 bcbcca bcc427 bccd7f bcd206 bce265 c0060c "
        "c03379 c03e50 c03e75 c03fdd c04e8a c05234 c05bbd c06194 c07009 c07831 c083c9 c084e0 "
        "c08b05 c09b63 c0a36d c0a938 c0ab2b c0b47d c0b5cd c0bc9a c0bfac c0bfc0 c0d026 c0d193 "
        "c0d46b c0da5e c0dcd7 c0e018 c0e1be c0e3fb c0e579 c0f4e6 c0f6c2 c0f6ec c0f9b0 c0ffa8 "
        "c40528 c40683 c4072f c40d96 c412ec c41688 c416c8 c4170e c42155 c4278c c42b44 c4345b "
        "c43eab c4447d c4473f c44f5f c4550d c457cd c45a86 c45e5c c463c4 c467d1 c469f0 c46dd1 "
        "c475ea c478a2 c47be3 c48025 c486e9 c49d08 c49f4c c4a1ae c4a402 c4aa99 c4b1d9 c4b8b4 "
        "c4bb03 c4d438 c4d738 c4d8d4 c4db04 c4de7b c4e287 c4f081 c4fbaa c4ff1f c4ff22 c80cc8 "
        "c81451 c81fbe c83049 c833e5 c839ac c83e9e c850ce c85195 c868de c884cf c88d83 c890f7 "
        "c8919d c894bb c89d18 c89f1a c8a776 c8b6d3 c8b78a c8bb81 c8bc9c c8bffe c8c2fa c8c465 "
        "c8ca63 c8d15e c8d1a9 c8e31d c8e5e0 c8e600 cc0577 cc087b cc1e56 cc1e97 cc208c cc3296 "
        "cc38e1 cc3dd1 cc4460 cc53b5 cc5c61 cc64a6 cc895e cc8a84 cc9096 cc915b cc96a0 cca223 "
        "ccb0a8 ccb182 ccb775 ccb7c4 ccba6f ccbbfe ccbc2b ccbce3 cccc81 ccd73c ccfa66 ccff90 "
        "d00477 d005e4 d00df7 d016b4 d02db3 d03e5c d04e99 d06158 d065ca d069c1 d06dc8 d06f82 "
        "d07380 d07ab5 d07d33 d07e01 d094cf d0b45d d0c65b d0c67f d0d04b d0d783 d0d7be d0e775 "
        "d0efc1 d0f3f5 d0f4f7 d0f815 d0ff98 d43f38 d440f0 d44649 d44f67 d45f7a d4612e d462ea "
        "d46aa8 d46ba6 d46e5c d47327 d47415 d47954 d48866 d48fa2 d49400 d494e8 d49b0c d49fdd "
        "d4a148 d4a254 d4a923 d4b110 d4bbe6 d4d51b d4d892 d4f242 d4f9a1 d801d0 d80a60 d8109f "
        "d81bb5 d81ea8 d820a2 d82918 d829f8 d84008 d847bb d8490b d85437 d854f2 d85982 d867d3 "
        "d86852 d86d17 d874df d876ae d880dc d88863 d88adc d89333 d89b3b d89e61 d8a491 d8b249 "
        "d8c771 d8c960 d8cc98 d8daf1 d8eba7 d8ef42 dc094c dc121d dc16b2 dc21e2 dc2727 dc2d3c "
        "dc333d dc42c8 dc6180 dc621f dc6b1b dc729b dc7385 dc7794 dc7e1d dc7ef5 dc868d dc8e6d "
        "dc9088 dc9166 dc9914 dc9c99 dca782 dcc64b dcd2fc dcd2fd dcd444 dcd7a0 dcd916 dcdb27 "
        "dcee06 dcef80 e00084 e00630 e00ce5 e00dee e0150b e0191d e01f6a e0247f e02481 e02861 "
        "e02e3f e03676 e04007 e04027 e04123 e04ba6 e04e5d e06cc5 e07726 e09796 e0a3ac e0ad9b "
        "e0aea2 e0c0b4 e0cc7a e0cdb8 e0d462 e0da90 e0e0fc e0e37c e0f330 e0f442 e406e0 e4072b "
        "e407b4 e40a16 e40eee e419c1 e4268b e43493 e435c8 e43ec6 e454e5 e468a3 e472e2 e47319 "
        "e47727 e47e66 e48210 e48326 e48ec5 e48f1d e4902a e4995f e4a7c5 e4a7d0 e4a8b6 e4b107 "
        "e4b224 e4b555 e4befb e4c1d8 e4c2d1 e4d373 e4db52 e4dc43 e4dccc e4fb5d e4fda1 e8088b "
        "e8136e e81e92 e8288d e82bc5 e83f67 e84d74 e84dd0 e84fa7 e86819 e86de9 e87e1c e880e7 "
        "e884c6 e8a34e e8a660 e8a6ca e8abf3 e8ac23 e8bdd1 e8c3c5 e8cd2d e8d765 e8d775 e8da3e "
        "e8ea34 e8ea4d e8f085 e8f654 e8f72f e8f9d4 e8fa23 e8fd35 e8ff98 ec1a02 ec1d53 ec233d "
        "ec388f ec3a52 ec3cbb ec4d47 ec536f ec551c ec5623 ec5aa3 ec753e ec7c2c ec8152 ec819c "
        "ec877c ec8914 ec8c9a eca1d1 eca62f ecaa8f ecb878 ecb9a5 ecc01b ecc5d2 eccb30 ece61d "
        "ece9f5 ecf8d0 f00fec f0210e f0258e f02fa7 f033e5 f037cf f03f95 f042f5 f04347 f05501 "
        "f05c0e f05d88 f063f9 f09838 f09bb8 f0a0b1 f0a4ea f0a951 f0b13f f0b715 f0bdee f0c42f "
        "f0c478 f0c850 f0c8b5 f0d7ee f0e4a2 f0f7e7 f0f7fc f0fac7 f0fee7 f406a3 f41d6b f4248b "
        "f425fe f438c1 f4419e f44588 f44c7f f44d3d f453e4 f4559c f45b29 f45c42 f462dc f4631f "
        "f46802 f47946 f47960 f487c5 f48918 f48e92 f49ff3 f4a157 f4a4d6 f4a59d f4b24e f4b78d "
        "f4bf80 f4c714 f4cb52 f4dcf9 f4deaf f4e3fb f4e451 f4e5f2 f4f28a f4fbb8 f800a1 f80113 "
        "f8075d f820a9 f823b2 f828c9 f8293a f82b7f f82e3f f82f65 f83b7e f83dff f83e95 f84abf "
        "f84cda f85329 f86eee f87588 f87907 f87d3f f89522 f89753 f898b9 f898ef f89a25 f89a78 "
        "f8af05 f8b132 f8bf09 f8c39e f8de73 f8e811 f8f7b9 fc0736 fc1193 fc122c fc1803 fc1bd1 "
        "fc1d3a fc2640 fc3f7c fc48ef fc4cef fc4da6 fc4e6d fc50d6 fc51b5 fc65b3 fc73fb fc79dd "
        "fc862a fc8743 fc931d fc9435 fca0f3 fca27e fcab90 fcbcd1 fcc766 fce1a6 fce33c fceb7b "
        "fcefd7 fcf738 fcf77b "
    ),
    "小米": (
        "009ec8 00c30a 00ec0a 04106b 046761 047a0b 04ae47 04b167 04c807 04cf8c 04d13a 04e598 "
        "081c6e 082525 08b339 0c07df 0c1daf 0c9838 0cc6fd 0cedc8 0cf346 10018c 102ab3 103f44 "
        "10c197 1449d4 14907a 14993e 14d881 14f65a 1801f1 185936 188740 18f0e4 1c2575 1c2ab0 "
        "1c8bef 1cccd6 1ceaac 2025cc 203462 2034fb 203b34 2047da 2072a9 2082c0 209952 20a60c "
        "20f478 241145 241fbe 246477 24cf24 24d337 28167f 285923 286c07 28d127 28e31f 2c0b97 "
        "2c0dcf 2c195c 2cd066 2cfe4f 3007eb 3050ce 341cf0 343932 3480b3 34b98d 34ce00 34f015 "
        "34fa1c 38a4ed 38c1ed 38c6bd 38e60a 3c135a 3c2ca6 3c3824 3c7f6e 3cafb7 3cbd3e 3ccd57 "
        "3cef59 400877 40313c 44237c 444a37 44579f 447147 44bdc8 44cbad 44df65 44e213 44f770 "
        "482ca0 488759 48fda3 4c0220 4c49e3 4c55b2 4c6371 4c8e19 4cc64c 4ce0db 4ce20f 4cf202 "
        "503dc6 504f3b 50642b 508811 508e49 508f4c 50926a 509839 50a009 50d2f5 50dad6 50ec50 "
        "50eef8 50fe39 5448e6 54c71e 582059 584498 58b623 58ea1f 5c0214 5c4071 5cd06e 5ce50c "
        "606ee8 60ab67 60f723 640980 646306 64644a 6490c1 649e31 64a200 64b473 64cc2e 64dde9 "
        "684db6 68abbc 68b8bb 68c44c 68dfdd 6c0699 6c0dc4 6c483f 6cf784 70217f 703a51 705fa3 "
        "709751 70bbe9 741575 742344 743822 7451ba 74f2fa 7802f8 7811dc 785333 789987 78d840 "
        "7c035e 7c03ab 7c0cf1 7c1dd9 7c2adb 7c49eb 7ca449 7cc294 7cd661 7cfd6b 8035c1 80878f "
        "808f97 80ad16 80e63c 844693 84aede 882f92 884604 8852eb 8854e0 886c60 88b951 88c397 "
        "8c53c3 8c5af8 8c7a3d 8caace 8cbebe 8cd0b2 8cd9d6 8cdef9 902aee 9078b2 90fb5d 941700 "
        "94626d 947bae 9487e0 948b93 94d331 9812e0 98171a 987552 98e081 98ee94 98f621 98fae3 "
        "9c28f7 9c2ea1 9c5a81 9c99a0 9c9d7e 9c9ed5 9cbcf0 a086c6 a439b3 a44519 a44bd5 a45046 "
        "a45590 a4a930 a4ba70 a4c3be a4c788 a4ccb3 a4e287 a4ff9f a82bd5 a86a86 a89ced ac1e9e "
        "ac6f73 ac8c46 acc1ee ace4d8 acf7f3 b00be2 b09c63 b0e235 b405a1 b4279b b460ed b47e9f "
        "b4c4fc b83bcc b850d8 b852e0 b85384 b894e7 b8ea98 bc6193 bc6ad1 bc7fa4 c01693 c05b44 "
        "c40bcb c46940 c46ab7 c4710f c493bb c82832 c83ddc c85ccc c8bf4c cc033d cc4210 cc4d75 "
        "ccb5d1 ccd843 ccda20 cceb5e d09c7a d0ae05 d0c1bf d0cec0 d41761 d43538 d4438a d4532a "
        "d45eec d4970b d4a365 d4d96a d4da21 d4f0ea d832e3 d86375 d893d4 d8b053 d8ce3a d8e374 "
        "d8eda8 dc3297 dc6ae7 dcb72e dced83 e01f88 e06267 e0806b e0b655 e0ccf8 e0dcff e41b43 "
        "e44519 e446da e484d3 e4aae4 e4bcaa e4d398 e4db6d e4fe43 e84a54 e85a8b e85fb4 e87eef "
        "e88843 e89847 e8ba17 e8f791 ec1055 ec30b3 ec4118 ec4d3e ecd09f ecfa5c f06c5d f0b429 "
        "f41a9c f4308b f460e2 f48b32 f4f5db f843ef f8710c f88306 f8a45f f8ab82 fc0296 fc1999 "
        "fc4345 fc5b8c fc64ba fca9f5 fcc17d fcd908 "
    ),
    "魅族": (
        "38bc1a 5ccd7c 683e34 90f052 "
    ),
    "努比亚": (
        "884dde dcf090 "
    ),
    "中兴": (
        "0015eb 0019c6 001e73 002293 002512 0026ed 004a77 0056f1 00e7e3 041dc7 042084 046ecb "
        "049573 08181a 083fbc 084473 086083 089ac7 08aa89 08e63b 08f606 0c014b 0c01a5 0c1262 "
        "0c3747 0c44c0 0c72d9 101081 1012d0 103c59 10d0ab 14007d 1409b4 142004 143ebf 146080 "
        "146b9a 14ca56 18132d 1844e6 185e0b 18686a 1879fd 18b0a4 18caa7 1c2704 1c674a 200889 "
        "20108a 202051 203aeb 205a1d 208986 20e882 20f307 24586e 2475fc 247e51 24a65e 24c013 "
        "24c44a 24d3f2 28011c 284d7d 287777 287b09 288cb8 28af21 28c87c 28db02 28dea8 28ff3e "
        "2c26c5 2c704f 2c957f 2cb6c2 2cf1bb 300c23 301f48 304074 304240 3058eb 309935 30b930 "
        "30c6ab 30cc21 30d386 30dce7 30f31d 34243e 342d0f 343654 343759 344a1b 344b50 344dea "
        "346987 347839 349677 34ac2f 34dab7 34de34 34e0cf 38165a 382835 384608 38549b 386e88 "
        "3890af 389148 389e80 38aa20 38c9b1 38d82f 38e1aa 38e2dd 38f6cf 3c6f9b 3c7625 3ca7ae "
        "3cbcd0 3cda2a 3cf652 3cf9f0 400ef3 405493 4413d0 443262 4441f0 445943 449a52 44a3c7 "
        "44f436 44fb5a 44ffba 481318 48282f 4859a4 485c54 485fdf 4896d9 48a74e 48d682 4c09b4 "
        "4c16f1 4c22c9 4c494f 4c4cd8 4cabfc 4cac0a 4ccbf5 504289 505d7a 505e24 5078b3 508cc9 "
        "50af4d 50e24e 540955 541f8d 5422f8 542b76 544617 5478f0 5484dc 5488d5 54be53 54ce82 "
        "54ded3 584bbc 585ff6 5872c9 589204 58d312 58ed99 58fe7e 58ffa1 5c101e 5c3a3d 5c4dbf "
        "5c7dae 5ca4f4 5cbbee 5ceb52 5cffa9 601466 601888 606bb3 6073bc 60e5d8 64136c 641c8d "
        "646e60 647520 648505 64baa4 64db38 64eb94 681ab2 68275f 682add 6877da 6887bd 688af0 "
        "68944a 689e29 689ff0 6c11ba 6c7742 6c8b2f 6ca75f 6cb881 6cd008 6cd2ba 70110e 702e22 "
        "706ac9 709f2d 74238d 7426ff 7433e9 743eea 744aa4 746f88 74866f 749781 74a78e 74b57e "
        "781d4a 7826a6 78305d 78312b 785237 787e42 7890a2 789682 78c1a7 78e8b6 7c3953 7c60db "
        "7c7d21 7c86f3 7cb30a 8006d9 802d1a 807c0a 808800 80b07b 80e8a4 84139f 841623 841c70 "
        "843c99 84742a 847460 8493b2 84f2c1 84f5eb 885dfb 887b2c 887fd5 889b74 889e96 88c174 "
        "88c78f 88d274 8c14b4 8c1801 8c68c8 8c7967 8c8e0d 8cdc02 8ce081 8ce117 8ceefd 901d27 "
        "9079cf 907e43 90869b 90b942 90c710 90c7d8 90d432 90d8f3 90fd73 940b83 94286f 949869 "
        "949f8b 94a7b7 94bf80 94cbcd 94e3ee 98006a 981333 9817f1 983fa4 986610 986cf5 989891 "
        "989ab9 98ee8c 98f428 98f537 9c2f4e 9c4fac 9c635b 9c63ed 9c6f52 9ca9e4 9cb400 9cd24b "
        "9ce91c a0092e a01077 a0552e a091c8 a0cff5 a0ec80 a41a6e a44027 a47e39 a4f33b a802db "
        "a84021 a87484 a89a8c a8a668 ac00d0 ac0416 ac6462 acad4b b00ad5 b075d5 b08b92 b0acd2 "
        "b0b194 b0c19e b40421 b41c30 b45f84 b472d4 b47ca6 b49842 b4b362 b4dedf b805ab b85213 "
        "b8d4bc b8dd71 b8e3bf b8f0b9 bc1695 bc41a0 bc4529 bc629c bcbd84 bcf45f bcf88b bcff54 "
        "c04943 c0515c c09296 c094ad c09fe1 c0b101 c0fd84 c421b9 c42728 c4741e c492d9 c4a366 "
        "c4ccf9 c4ebff c84c78 c85a9f c864c7 c87b5b c89828 c8b0b2 c8eaf8 cc1afa cc29bd cc763a "
        "cc7b35 cca08f ccb777 ccc253 d0154a d058a8 d05919 d05ba8 d0608c d071c4 d0bb61 d0c730 "
        "d0dd7c d0f928 d0f99b d437d7 d45f2c d46195 d47226 d476ea d4955d d49e05 d4b709 d4c1c8 "
        "d4e3c5 d4f756 d8097f d80ae6 d8312c d83139 d84a2b d855a3 d860e6 d86bfc d87495 d8855e "
        "d88c73 d89a0d d8a0e8 d8a8c8 d8b2aa d8e844 dc028e dc3052 dc3642 dc5193 dc6880 dc7137 "
        "dcdfd6 dce5d8 dcf8b9 e01954 e0383f e04102 e07c13 e09d1e e0a1ce e0a447 e0b668 e0c29e "
        "e0c3f3 e0dad7 e447b3 e44e12 e45bb3 e4604d e466ab e47723 e47e9a e47f3c e4bd4b e4ca12 "
        "e4cda7 e808af e84368 e8567a e86e44 e88175 e8a1f8 e8acad e8b541 e8e7c3 ec1d7f ec237b "
        "ec6cb5 ec725b ec79c0 ec8263 ec8a4c ecc342 ecc3b0 ecf0fe f00c51 f01b24 f07a55 f084c9 "
        "f0ab1f f0ed19 f412da f41af7 f41f88 f42d06 f42e48 f43a7b f46de2 f4b5aa f4b8a7 f4e4ad "
        "f4e84f f4f647 f4fc49 f80df0 f856c3 f864b8 f8731a f87928 f8a34f f8dfa8 fc2d5e fc4009 "
        "fc449f fc8a3d fc8af7 fc94ce fcabf5 fcc897 fcfa21 "
    ),
    "摩托罗拉": (
        "00047d 000a28 000ec7 001885 001f92 002075 002437 002492 006201 00a0bf 00b8b6 00e00c "
        "00fade 0434f6 04d395 0838e6 083f21 08aa55 08cc27 0c7165 0c7db0 0ccb85 0cec8d 102b1c "
        "10746f 140589 141aa3 1430c6 1438fa 185f27 1c56fe 1c64f0 2036d0 20ab53 20b868 2446c8 "
        "24b5b9 24d53b 24da9b 2812d0 2c1719 2cfdab 3009c0 304b07 3083d2 34bb26 3880df 38e39f "
        "38ec07 40786a 408805 40a108 40fafe 441c7f 4458e4 4480eb 482cea 4888ca 4ccc34 4ce4b6 "
        "50131d 5016f4 502fbb 504472 542758 58d9c3 5c5188 601d91 608d28 60beb5 6411a4 64db43 "
        "68871c 689268 68c44d 6c976d 74136a 74b059 74bef3 78d6dc 7c4685 7c7b1c 7ca05e 7ca53e "
        "8058f8 806c1b 84100d 8457eb 84b8b8 88797e 88b4a6 8c4e46 8cf112 9068c3 90735a 90b141 "
        "90b9f9 94be46 980ca5 982ba6 9c862b 9cd917 a0465a a422b6 a42df1 a470d6 a89675 a8d88d "
        "b04ab4 b07994 b0c2c7 b83446 b87e39 b898ad b8a25d b8e28c bc1d89 bc98df bcffeb c06b55 "
        "c08c71 c4493e c484c0 c4a052 c805a4 c85895 c89f0c c8a1dc c8c750 c8d959 cc0df2 cc61e5 "
        "ccc3ea d00401 d07714 d0f88c d45b51 d45e89 d463c6 d4c94b d8630d d8cfbf dcbfe9 dceb4d "
        "e01ffc e0757d e09861 e0a366 e42224 e426d5 e4907e e89120 ec08e5 ec8892 eced73 f02e7a "
        "f0d7aa f4f1e1 f4f524 f81f32 f8cfc5 f8e079 f8ef5d f8f1b6 fcb9df fcd436 "
    ),
    "联想": (
        "00061b 0012fe 10c595 1436c6 149fe8 207693 48c35a 503cc4 6099d1 60d9a0 6c5f1c 70720d "
        "74042b 809621 80cf41 88708c 98ffd0 9c9613 a03299 a41194 a48cdb ac3870 c8ddc9 cc07e4 "
        "d4223f d853bc d87157 e02cb2 ec89f5 "
    ),
    "三星": (
        "0000f0 000278 0007ab 000918 000dae 000de5 001247 0012fb 001377 001599 0015b9 001632 "
        "00166b 00166c 0016db 0017c9 0017d5 0018af 001a8a 001b98 001c43 001d25 001df6 001e7d "
        "001ee1 001ee2 001fcc 001fcd 002119 00214c 0021d1 0021d2 002339 00233a 002399 0023c2 "
        "0023d6 0023d7 002454 002490 002491 0024e9 002538 002566 002567 002637 00265d 00265f "
        "002b70 006f64 007204 0073e0 007c2d 007d3b 008701 00b5d0 00bf61 00c3f4 00e064 00e3b2 "
        "00f46f 00fa21 04180f 041bba 04292e 04b1a1 04b429 04b9e3 04ba8d 04bdbf 04cb01 04d6aa "
        "04e4b6 04fe31 08023c 0808c2 081093 08152f 0821ef 08373d 083d88 087808 088c2c 08a5df "
        "08aed6 08bfa0 08c5e1 08d42b 08eca9 08ee8b 08fc88 08fd0e 0c02bd 0c1420 0c2fb0 0c323a "
        "0c715d 0c8910 0c8dca 0ca8a7 0cb319 0cdfa4 0ce0dc 1007b6 101dc0 1029ab 102b41 103047 "
        "103917 103b59 1077b1 1089fb 108ee0 109266 10abc9 10d38a 10d542 10e4c2 10ec81 140152 "
        "140b9e 141f78 1432d1 1449e0 14568e 1489fd 1496e5 149f3c 14a364 14a6b9 14b484 14bb6e "
        "14e01d 14f42a 1816c9 1819d6 181eb0 182195 18227e 182654 182666 183a2d 183f47 184617 "
        "184e16 184ecb 1854cf 185bb3 1867b0 1869d4 188331 18895b 18ab1d 18b83d 18bfb3 18ce94 "
        "18e2c2 1c232c 1c3576 1c3ade 1c5a3e 1c62b8 1c66aa 1c76f2 1c869a 1caf05 1caf4a 1ce57f "
        "1ce61d 1cf8d0 2013e0 2015de 202680 202d07 20326c 203b67 205531 205ef7 206432 206e9c "
        "20cc73 20d390 20d5bf 20dbab 240935 240a3f 241153 24181d 2424b7 244b03 244b81 245ab5 "
        "2460b3 246800 2468b0 24920e 24a452 24c613 24c696 24dbed 24f0d3 24f40a 24f5aa 24fce5 "
        "2802d8 280708 2827bf 28395e 283dc2 2872c6 288335 28987b 289f04 28af42 28bab5 28c21f "
        "28cc01 28de1c 28e6a9 2c0e3d 2c15bf 2c4053 2c4401 2c9975 2cae2b 2cbaba 2cda46 30074d "
        "301966 306222 306a85 307467 3096fb 30ab6a 30c7ae 30c9cc 30cbf8 30cda7 30d587 30d6c9 "
        "30de52 34145f 3423ba 342d0d 343111 3482c5 348a7b 34aa8b 34be00 34c232 34c3ac 34e3fb "
        "34f043 34f084 380195 380a94 380b40 3816d1 382dd1 382de8 384a80 3868a4 386a77 388a06 "
        "388cef 388f30 389496 389af6 38aa3c 38d40b 38ece4 3c0518 3c0a7a 3c195e 3c20f6 3c2983 "
        "3c318a 3c576c 3c5a37 3c6200 3c8bfe 3ca10d 3cbbfd 3cdcbc 3cf7a4 400e85 4011c3 40163b "
        "4035e6 405ef6 40d3ae 40de24 40e99b 4416fa 444e1a 44552b 445ce9 446d6c 44783e 448f17 "
        "44c63c 44ea30 44f459 48137e 4827ea 483f72 4844f7 4849c7 485169 4861ee 48794d 489a58 "
        "489dd1 48bce1 48c796 48ef1c 4c2e5e 4c3946 4c3c16 4c5739 4c6641 4c66a6 4ca56d 4cbca5 "
        "4cc95e 4cdd31 4cebb0 4cecee 5001bb 503275 503da1 5049b0 5050a4 5056bf 507705 508569 "
        "5092b9 509ea7 50a4c8 50b7c3 50c8e5 50ccf8 50ddab 50f0d3 50f520 50fc9f 54104f 54219d "
        "543ad6 5440ad 5444a3 54880e 5492be 549b12 54b802 54bd79 54d17d 54dd4f 54f201 54fa3e "
        "54fcf0 582071 5879e0 58a639 58b10f 58c38b 58c5cb 5c0a5b 5c10c5 5c2e59 5c3c27 5c497d "
        "5c5136 5c5181 5c5e0a 5c865c 5c9960 5ca39d 5cac3d 5cc1d7 5ccb99 5cd33d 5cdc49 5ce8eb "
        "5cedf4 5cf6dc 603aaf 60684e 606bbd 6077e2 607fcb 608e08 608f5c 609578 60a10a 60a4d0 "
        "60af6d 60b4a2 60c5ad 60d0a9 60ff12 64037f 6407f6 6417cd 641b2f 641cae 641cb0 6456b5 "
        "645df4 6466d8 646cb2 647791 647bce 6489f1 64ace0 64b310 64b5f2 64b853 64d0d6 64e7d8 "
        "680571 682737 684898 684ae9 685acf 6872c3 687d6b 687dac 68bfc4 68dfe4 68e7c2 68ebae "
        "68fcca 6c006b 6c2f2c 6c2f8a 6c5563 6c70cb 6c8336 6cacc2 6cb7f4 6cc7ec 6cddbc 6cf373 "
        "700971 701f3c 70288b 702ad5 704ee0 705aac 70b13d 70ce8c 70f927 70fd46 74190a 741eb1 "
        "74458a 745f00 746dfa 748b23 749ef5 74eb80 74f441 74f67a 78009e 781fdb 782327 7825ad "
        "7833c6 783716 7840e4 7846d4 78471d 7849d7 78521a 78595e 786089 789ed0 78a873 78abbb "
        "78b6fe 78bdbc 78c11d 78c3e9 78d6f0 78e0c5 78f238 78f7be 7c0a3f 7c0bc6 7c1c68 7c2302 "
        "7c2edd 7c38ad 7c6456 7c752d 7c787e 7c7bbf 7c8956 7c8bb5 7c9122 7cc225 7cf854 7cf90e "
        "800794 800d3f 8018a7 801970 8020fd 8031f0 80398c 804786 804e70 804e81 80542d 80549c "
        "805719 80656d 8075bf 807b3e 8086d9 808943 808abd 809ff5 80ceb9 840b2d 84119e 841985 "
        "842289 842519 8425db 842e27 8437d5 843838 845181 8455a5 845f04 849866 84a466 84b541 "
        "84c0ef 84eee4 88299c 88329b 885e54 887598 888322 889b39 889f6f 88a303 88add2 88bd45 "
        "8c1abf 8c2e72 8c6a3b 8c71f8 8c7712 8c79f5 8c83e1 8c9885 8ca3ec 8cb0e9 8cb84a 8cbfa6 "
        "8cc5d0 8cc8cd 8cdee6 8ce5c0 8cea48 8cf5a3 9000db 900628 900a48 90187c 90633b 906989 "
        "908175 9097f3 90b144 90b622 90eec7 90f1aa 90f80c 9401c2 942ddc 94350a 945103 945244 "
        "9463d1 9476b7 947be7 948bc1 94b10a 94b43a 94d771 94e129 94e6ba 98063c 980c82 980d6f "
        "981dfa 982d68 98398e 983fe8 984e8a 9852b1 9880ee 988389 98b08b 98b8bc 98d742 98fb27 "
        "9c0298 9c2595 9c2a83 9c2e7a 9c3928 9c3aaf 9c5fb0 9c65b0 9c73b1 9c8306 9c8c6e 9ca513 "
        "9cd35b 9ce063 9ce6e7 9cf27e a00798 a00bba a01081 a01b9e a02195 a027b6 a0562c a06090 "
        "a07591 a07d9c a0821f a0ac69 a0b0bd a0b4a5 a0cbfd a0d05b a0d722 a0d7f3 a407b6 a4307a "
        "a46cf1 a475b9 a48431 a49a58 a49ddd a49fe7 a4a490 a4c69a a4d990 a4ebd3 a803cc a80600 "
        "a816d0 a82bb9 a830bc a8346a a84b4d a8515b a87650 a8798d a87c01 a88195 a887b3 a89fba "
        "a8ba69 a8cab9 a8d162 a8db03 a8ee67 a8f274 ac1e92 ac3613 ac5322 ac5a14 ac5f3e ac6c90 "
        "ac80fb acafb9 acc33a acee9e b047bf b04a6a b05476 b064e0 b06fe0 b099d7 b0c4e7 b0c559 "
        "b0d09c b0de31 b0df3a b0e45c b0ec71 b0f2f6 b407f9 b40b1d b41584 b41a1d b43a28 b440dc "
        "b46293 b47064 b47443 b479a7 b49d02 b4bff6 b4ce40 b4d5e5 b4ef39 b857d8 b85a73 b85e7b "
        "b86ce8 b8a0b8 b8a825 b8b409 b8bbaf b8bc5b b8c68e b8d9ce bc0eab bc107b bc1485 bc20a4 "
        "bc277a bc32b2 bc4486 bc455b bc4760 bc5274 bc5451 bc72b1 bc765e bc79ad bc7abf bc7e8b "
        "bc851f bc8ccd bc9307 bca080 bca58b bcb1f3 bcb2cc bcd11f bce63f bcebe8 bcf730 c01173 "
        "c0174d c0238d c03d03 c048e6 c06599 c07ad6 c087eb c08997 c09727 c0bdc8 c0bdd1 c0d2dd "
        "c0d3c0 c0d5e2 c0dcda c418e9 c41c07 c44202 c45006 c4576e c45d83 c462ea c4731e c47764 "
        "c47d9f c488e5 c493d9 c4ae12 c4ef3d c8120b c81479 c819f7 c83870 c8418a c85142 c87e75 "
        "c8908a c8a6ef c8a823 c8ba94 c8bd4d c8bd69 c8d7b0 cc051b cc07ab cc20ac cc2119 cc3a61 "
        "cc464e cc6ea4 ccb11a cce686 cce9fa ccf826 ccf9e8 ccf9f0 ccfe3c d003df d004b0 d0176a "
        "d01b49 d022be d02544 d03169 d039fa d056fb d059e4 d0667b d07fa0 d087e2 d0b128 d0c1b1 "
        "d0c24e d0d003 d0dfc7 d0fccc d411a3 d42ca6 d47ae2 d487d8 d48890 d48a39 d49dc0 d4ae05 "
        "d4e6b7 d4e8b2 d80831 d80b9a d831cf d85575 d857ef d85b2a d868a0 d868c3 d87154 d890e8 "
        "d89d13 d8a35c d8c4e9 d8e0e1 dc44b6 dc6672 dc69e2 dc7144 dc74a8 dc87f8 dc8983 dc9ded "
        "dcc49c dccce6 dccf96 dcdce2 dcf756 e0036b e09971 e09d13 e0aa96 e0c377 e0cbee e0d083 "
        "e0db10 e41088 e4121d e432cb e440e2 e458b8 e458e7 e45d75 e47cf9 e47dbd e49282 e492fb "
        "e49f7d e4a430 e4b021 e4e0c5 e4ece8 e4f3c4 e4f8ef e4faed e8039a e81132 e83a12 e84e84 "
        "e8508b e85497 e86dcb e87f6b e89309 e8aacb e8b4c8 e8c913 e8e5d6 ec107b ec1f72 ec7cb6 "
        "ec90c1 ec9bf3 ecaa25 ecb550 ece09b f0051b f008f1 f025b7 f03965 f0524d f05a09 f05b7b "
        "f065ae f067b1 f06bca f0704f f0728c f08a76 f0cd31 f0e426 f0e77e f0ee10 f0f564 f400a2 "
        "f40228 f409d8 f40e22 f42b8c f4428f f47190 f47b5e f47def f49f54 f4c248 f4d9fb f4dd06 "
        "f4f309 f4fefb f8042e f83f51 f84e58 f85b6e f877b8 f884f2 f88f07 f8d0bd f8e61a f8f1e6 "
        "fa63e1 fc0012 fc039f fc1910 fc1a46 fc1f19 fc4203 fc643a fc6e83 fc8f90 fc936b fca13e "
        "fca621 fcaab6 fcc734 fcde90 fce5f0 fcf136 "
    ),
    "Apple": (
        "000393 000502 000a27 000a95 000d93 0010fa 001124 001451 0016cb 0017f2 0019e3 001b63 "
        "001cb3 001d4f 001e52 001ec2 001f5b 001ff3 0021e9 002241 002312 002332 00236c 0023df "
        "002436 002500 00254b 0025bc 002608 00264a 0026b0 0026bb 003065 003ee1 0050e4 0056cd "
        "005b94 006171 0066dc 006d52 007d60 00812a 008865 008a76 009235 0097f1 00a040 00b362 "
        "00c585 00c610 00cdfe 00db70 00f39f 00f4b9 00f76f 040cce 04137a 041552 041e64 042665 "
        "042ec1 0434cf 0441a5 04489a 044bed 0452f3 045453 046865 0469f8 047295 0472ef 0499b9 "
        "0499bb 049d05 04b5b2 04bc6d 04bfd5 04d3cf 04db56 04e536 04f13e 04f7e4 080007 08240b "
        "082573 082cb6 085d53 086202 086518 086698 086d41 087045 087402 0887c7 088edc 089542 "
        "08c729 08c7b5 08e64b 08e689 08f4ab 08f69c 08f8bc 08ff44 0c1539 0c1563 0c19f8 0c2d71 "
        "0c3021 0c3b50 0c3e9f 0c4de9 0c5101 0c517e 0c53b7 0c6ac4 0c6f8b 0c74c2 0c771a 0c85e1 "
        "0ca3b2 0cbc9f 0cc56c 0ccc5d 0cce6b 0cd746 0cdbea 0ce441 0ce5a1 0cfbcf 100020 101c0c "
        "102959 102fca 103025 1040f3 10417f 104210 107dc8 1093e9 1094bb 109add 109e6b 109f41 "
        "10a1da 10a2d3 10a4c9 10b588 10b9c4 10bd3a 10cee9 10cf0f 10da63 10ddb1 10e2c9 140498 "
        "14109f 14147d 141a97 141ba0 14205e 142876 142d4d 1435b7 145a05 1460cb 147ae4 147dda "
        "147fce 148509 14876a 1488e6 148f79 148fc6 14946c 1495ce 149877 1499e2 149d99 14b653 "
        "14bd61 14c213 14c88b 14d00d 14d19e 14d55c 14f287 182032 1832de 183451 183eef 183f70 "
        "184a53 1855e3 1856c3 186590 187eb9 18810e 189efc 18a084 18af61 18af8f 18b842 18e671 "
        "18e7b0 18e7f4 18ee69 18f1d8 18f643 18fab7 1c0d7d 1c0ec2 1c1ac0 1c1dd3 1c36bb 1c3c78 "
        "1c57dc 1c5cf2 1c61bf 1c6a76 1c7125 1c7754 1c8682 1c8e2a 1c9148 1c9180 1c9e46 1caba7 "
        "1cb3c9 1ce209 1ce62b 1cf64c 1cf9d5 200484 200e2b 201582 201a94 202df6 2032c6 2037a5 "
        "203cae 20463a 20521d 206980 20768f 2078cd 2078f0 207d74 20845f 208c0a 2091df 209bcd "
        "20a2e4 20a5cb 20ab37 20c9d0 20e2a8 20e874 20ee28 20f4d4 20fa85 241b7a 241eeb 24240e "
        "242aea 24559a 245ba7 245e48 246d10 24a074 24a2e1 24ab81 24b339 24d0df 24e314 24f094 "
        "24f677 28022e 280244 280b5c 282d7f 2834ff 283737 2849e9 284b54 28575d 285aeb 286ab8 "
        "286aba 2877f1 2883c9 288eec 288ff6 28a02b 28c1a0 28c538 28c709 28cfda 28cfe9 28d5b1 "
        "28e02c 28e14c 28e7cf 28ea2d 28ec95 28ed6a 28f033 28f076 28ff3c 2c1809 2c1cf7 2c1f23 "
        "2c200b 2c326a 2c3361 2c57ce 2c61f6 2c7600 2c7cf2 2c81bf 2c8217 2c9520 2cb43a 2cbc87 "
        "2cbe08 2cc253 2cca16 2cdf68 2cf0a2 2cf0ee 300916 300e43 3010e4 3035ad 303b7c 305714 "
        "30636b 307ad2 308216 309048 3090ab 30a033 30a7f5 30c0ae 30d53e 30d7a1 30d875 30d9d9 "
        "30e04f 30e226 30f7c5 30fe6c 3408bc 340e22 3410be 341298 34159e 342840 342b6e 34318f "
        "34363b 344262 3451c9 346691 347c25 348296 348c5e 34a395 34a8eb 34ab37 34b1eb 34c059 "
        "34c386 34daa1 34e2fd 34e8cb 34ee16 34f68d 34f8dd 34fd6a 34fe77 380484 3809fb 380f4a "
        "38484c 38539c 386233 3865b2 3866f0 3871de 387f8b 3888a4 38892c 389cb2 38b54d 38c43a "
        "38c986 38cada 38e13d 38ec0d 38f9d3 3c0630 3c0754 3c07d7 3c15c2 3c1eb5 3c22fb 3c2ccd "
        "3c2ef9 3c2eff 3c3464 3c39c8 3c3b77 3c4dbe 3c5002 3c6d89 3c7d0a 3ca6f6 3cab8e 3cbf60 "
        "3cbfd7 3ccd36 3ccd40 3cd0f8 3cdd57 3ce072 3cfb02 402619 402f53 403004 40331a 403cfc "
        "404d7f 404e9e 406c8f 4070f5 407911 40831d 4089c2 40921a 4098ad 409c28 40a6d9 40b395 "
        "40b3fa 40bc60 40c711 40cbc0 40d160 40d32d 40da5c 40e64b 40edcf 40f946 440010 4409da "
        "4418fd 441b88 441eb0 4425f4 442a60 443583 444adb 444c0c 4463b6 4490bb 449d76 449e8b "
        "44a10e 44a7f4 44a8fc 44c65d 44d884 44da30 44e66e 44e853 44f09e 44f21b 44fb42 480a28 "
        "48262c 482b75 48352b 4835ab 483b38 48437c 484baa 4860bc 48746e 48a195 48a91c 48b8a3 "
        "48bf6b 48ca68 48d705 48e15c 48e1ca 48e9f1 4c091b 4c20b8 4c2eb4 4c3275 4c569d 4c57ca "
        "4c5d6a 4c6be8 4c74bf 4c7975 4c7c5f 4c7cd9 4c820c 4c8d79 4c97cc 4c9ff1 4cab4f 4cad35 "
        "4cb199 4cb910 4ccdb6 4cd012 4ce650 4ce6c0 501fc6 5023a2 503237 503b70 50578a 507a55 "
        "507ac5 508114 5082d5 50a67f 50a6d8 50b127 50bc96 50de06 50ead6 50ed3c 50f265 50f351 "
        "50f4eb 540910 542696 542906 542a43 542b8d 5432c7 5433cb 544e90 5462e2 54724f 549963 "
        "549f13 54ae27 54b8db 54e43a 54e61b 54eaa8 54ebe9 580ad4 580fa5 581faa 582a93 583653 "
        "58404e 5851a3 585595 5855ca 5856aa 5864c4 58666d 586b14 5873d8 587f57 5893e8 58ad12 "
        "58b035 58b965 58d349 58e28f 58e6ba 5c0947 5c13ac 5c13cc 5c1bf4 5c1dd9 5c23c2 5c3e1b "
        "5c50d9 5c5230 5c5284 5c5948 5c7017 5c8730 5c89bc 5c8d4e 5c9175 5c95ae 5c969d 5c97f3 "
        "5c9977 5c9ba6 5ca12e 5cadba 5cadcf 5cb8b7 5ce91e 5cf5da 5cf7e6 5cf938 600308 6006e3 "
        "600f6b 602ed5 6030d4 60334b 603e5f 6057c8 606525 606944 6070c0 607ec9 608110 608246 "
        "608373 608b0e 608c4a 609217 609316 6095bd 609ac1 60a37d 60bec4 60c547 60c807 60ca3a "
        "60d039 60d9c7 60dd70 60de18 60f445 60f549 60f81d 60facd 60fb42 60fda6 60fec5 640bd7 "
        "640c91 64200c 643135 6441e6 644842 645a36 645aed 646d2f 647033 6476ba 649abe 64a3cb "
        "64a5c3 64b0a6 64b9e8 64bd6d 64c045 64c753 64c905 64d2c4 64e682 680927 681a47 682f67 "
        "683036 683b09 683ec0 684465 6845cc 684a5f 685b35 685edd 68644b 6883cb 68967b 689c70 "
        "68a593 68a729 68a86d 68ab1e 68ae20 68cac4 68d93c 68dbca 68e580 68ef43 68efdc 68fb7e "
        "68fef7 6c1270 6c19c0 6c1f8a 6c3aff 6c3e6d 6c4008 6c4a85 6c4d73 6c709f 6c72e7 6c7e67 "
        "6c8dc1 6c94f8 6c96cf 6cab31 6cb133 6cc26b 6ce5c9 6ce85c 701124 701384 7014a6 7022fe "
        "70317f 703c69 703eac 70480f 704ca2 705681 7062cb 70700d 7072fe 7073cb 7081eb 708cf2 "
        "709684 70a2b3 70ae2a 70aed5 70b306 70bb5b 70cd60 70dee2 70e72c 70ea5a 70ece4 70ef00 "
        "70f087 70f94a 740ea4 7414d0 7415f5 741bb2 742917 742959 743174 743f8e 744218 74428b "
        "74650c 74718b 7473b4 747786 748114 748d08 748f3c 749eaf 74a6cd 74b587 74cc40 74d5e8 "
        "74e1b6 74e2f5 74e987 78028b 7831c1 783a84 783f4d 784f43 785ecc 7864c0 7867d7 786c1c "
        "78753e 787984 787b8a 787e61 78886d 78960d 789f70 78a3e4 78a7c7 78ca39 78d162 78d75f "
        "78e3de 78fbd8 78fd94 7c0191 7c04d0 7c11be 7c2499 7c296f 7c2aca 7c3b2d 7c4b26 7c4fcd "
        "7c5049 7c59b1 7c6130 7c6d62 7c6df8 7c9a1d 7ca1ae 7cab60 7cc06f 7cc180 7cc3a1 7cc537 "
        "7cc8df 7cd1ad 7cd1c3 7cd2da 7cd62c 7cecb1 7cf05f 7cf34d 7cfadf 7cfc16 80006e 80045f "
        "800c67 801242 801d39 803fd4 804715 804971 804a14 8054e3 805fc5 80657c 808223 8083f6 "
        "80929f 80953a 809698 80a997 80af19 80b03d 80b989 80be05 80c327 80d1ce 80d605 80e650 "
        "80ea96 80ed2c 840511 840f4c 842789 842999 842f57 843835 844167 846878 84788b 848506 "
        "8488e1 8489ad 848c8d 848e0c 849437 84a134 84ab1a 84ac16 84ad8d 84b153 84b1e4 84d328 "
        "84fcac 84fcfe 88039e 881032 8817a8 881908 881e5a 881fa1 88200d 882c31 884d7c 8851f2 "
        "885395 8863df 886440 88665a 8866a5 886b6e 886bdb 887015 887e9b 88a479 88a9b7 88ae07 "
        "88b291 88b7eb 88b945 88c08b 88c663 88cb87 88d546 88e87f 88e9fe 88f2ce 8c006d 8c08aa "
        "8c26aa 8c2937 8c2daa 8c3396 8c5877 8c7aaa 8c7b9d 8c7c92 8c8283 8c8590 8c861e 8c8ef2 "
        "8c8fe9 8c91a4 8c986b 8cc246 8cec7b 8cf4f5 8cfaba 8cfe57 9027e4 902c09 9035a2 903c92 "
        "904cc5 904de2 905f7a 9060f1 90623f 907240 90812a 908158 90840d 908c43 908d6c 909b6f "
        "909c4a 90a25b 90ac6d 90b0ed 90b21f 90b790 90b931 90c1c6 90cde8 90dd5d 90e17b 90ecea "
        "90fd61 940bcd 940c98 940e5f 941625 942157 942b68 943fd6 945c9a 948978 949426 94ad23 "
        "94b01f 94bf2d 94e96a 94ea32 94f6a3 94f6d6 9800c6 9801a7 9803d8 98076a 980daf 9810e8 "
        "981ca2 983c8c 9842f5 98460a 98502e 985aeb 9860ca 98698a 989e63 98a5f9 98b379 98b8e3 "
        "98ca33 98cab5 98cf7d 98d6bb 98dd60 98e0d9 98e859 98f0ab 98fe94 98fee1 9c04eb 9c1a25 "
        "9c207b 9c28b3 9c293f 9c35eb 9c3e53 9c4fda 9c583c 9c5884 9c6076 9c648b 9c760e 9c79e3 "
        "9c84bf 9c8ba0 9c924f 9ca9c5 9cc394 9cdaa8 9ce33f 9ce65e 9cf387 9cf3ac 9cf48e 9cfa76 "
        "9cfc01 9cfc28 a01828 a03be3 a04ea7 a04ecf a05272 a056f3 a07817 a0782d a087be a0999b "
        "a09a8e a09d22 a0a309 a0b40f a0c1c5 a0d1b3 a0d795 a0e390 a0edcd a0ee1a a0fbc5 a40987 "
        "a416c0 a43135 a44280 a45e60 a46706 a477f3 a483e7 a4b197 a4b805 a4c337 a4c361 a4c6f0 "
        "a4cf99 a4d18c a4d1d2 a4d23e a4d931 a4e975 a4f1e8 a4f6e6 a4f6e8 a4f841 a4f921 a4fc14 "
        "a81af1 a82066 a82c89 a84a28 a851ab a85b78 a85bb7 a85c2c a85f61 a860b6 a8667f a87cf8 "
        "a8817e a886dd a88808 a88e24 a88fd9 a8913d a8968a a89c78 a8abb5 a8bb56 a8bbcf a8be27 "
        "a8fad8 a8fe9d ac007a ac0775 ac15f4 ac1615 ac1d06 ac1f74 ac293a ac3c0b ac4500 ac49db "
        "ac5c2c ac61ea ac7f3e ac82f0 ac86a3 ac87a3 ac88fd ac9085 ac9738 acbc32 acbcb5 acc906 "
        "accf5c acdfa1 ace4b5 ace6fb acfdec b01831 b019c6 b03495 b035b5 b03f64 b0481a b065bd "
        "b067b5 b0702d b07219 b08c75 b09200 b09fba b0bba9 b0be83 b0ca68 b0d576 b0de28 b0e5ef "
        "b0e5f9 b0ec69 b0f1d8 b418d1 b41974 b41bb0 b440a4 b44bd2 b45575 b456e3 b45976 b485e1 "
        "b48b19 b496a5 b49cdf b4aec1 b4f0ab b4f61c b4fa48 b8011f b80533 b8098a b8144d b817c2 "
        "b8211c b8220c b82aa9 b8374a b83c28 b841a4 b844d9 b845eb b8496d b84fa7 b853ac b85d0a "
        "b8634d b8782e b87bc5 b881fa b88d12 b89047 b8b2f8 b8c111 b8c75d b8e60c b8e856 b8f12a "
        "b8f6b1 b8ff61 bc0963 bc1827 bc2a51 bc37d3 bc3baf bc4cc4 bc4f2d bc52b7 bc5436 bc6778 "
        "bc6c21 bc74ea bc804e bc89a7 bc89c1 bc926b bc9f58 bc9fef bca5a9 bca920 bcb863 bcbb58 "
        "bcd074 bce143 bcec5d bcfed9 c01754 c01ada c02c5c c04442 c06394 c06c0c c0847a c0956d "
        "c09ad0 c09f42 c0a53e c0a600 c0b22f c0b658 c0c7db c0ccf8 c0cecd c0d012 c0e862 c0f2fb "
        "c40b31 c41234 c41411 c4168f c42ad0 c42c03 c435d9 c4491b c4524f c45bac c4618b c48466 "
        "c484fc c4910c c49880 c4acaa c4b301 c4b349 c4c17d c4c36b c4eb81 c4f445 c4f7c1 c81ee7 "
        "c81fe8 c82a14 c8334b c83c85 c869cd c86f1d c8806d c88550 c889f3 c8b1cd c8b5b7 c8bcc8 "
        "c8d083 c8e0eb c8f650 cc088d cc08e0 cc08fa cc115a cc20e8 cc22fe cc25ef cc2746 cc29f5 "
        "cc2db7 cc3f36 cc4463 cc4b04 cc6023 cc660a cc68e0 cc69fa cc722a cc785f cc808f cc817d "
        "ccbe61 ccc760 ccc95d ccd281 d0034b d011e5 d023db d02598 d02b20 d03311 d03e07 d03faa "
        "d04d86 d04f7e d058a5 d06544 d06b78 d0817a d0880c d09282 d0a637 d0b324 d0c050 d0c5f3 "
        "d0d23c d0d2b0 d0d49f d0dad7 d0e140 d0e581 d40cfd d40f9e d4126e d42dcc d42fca d440cf "
        "d446e1 d45763 d4619d d461da d463c0 d468aa d48e83 d4909c d49a20 d4a33d d4c9d7 d4ce40 "
        "d4dccd d4f46f d4fb8e d4ff1a d8004d d81c79 d81d72 d83062 d846ce d84c90 d87475 d88f76 "
        "d89695 d89e3f d8a25e d8bb2c d8be1f d8cf9c d8d1cb d8dc40 d8de3a d8e593 dc080f dc0c5c "
        "dc1057 dc2b2a dc2b61 dc3714 dc415f dc45b8 dc5285 dc5392 dc56e7 dc6dbc dc71d0 dc8084 "
        "dc86d8 dc9396 dc9566 dc9b9c dc9e8f dca4ca dca904 dcb54f dcd3a2 dce541 dcf4ca e02611 "
        "e02b96 e0338e e05f45 e06678 e06d17 e0897e e0925c e0accb e0b52d e0b55f e0b9ba e0ba78 "
        "e0bda0 e0bfb2 e0c3ea e0c767 e0c97a e0eb40 e0f5c6 e0f847 e4013b e425e7 e42b34 e42f37 "
        "e44389 e450eb e45341 e47010 e47684 e48b7f e490fd e498d6 e49a79 e49adc e49c67 e4b16c "
        "e4b2fb e4c0fe e4c63d e4ce8f e4e0a6 e4e4ab e8040b e80688 e81cd8 e83617 e84a78 e85f02 "
        "e87865 e87f95 e8802e e88152 e8854b e88d28 e898ee e8a730 e8b2ac e8c386 e8fbe9 e8febe "
        "e8fff4 ec0d51 ec2651 ec28d3 ec2c0d ec2c73 ec2ce2 ec3586 ec42cc ec4654 ec7379 ec8150 "
        "ec852f ec97a2 eca907 ecadb8 ecced7 ecd508 ecdcaa ece60e ece9d2 ecff3a f004e1 f01898 "
        "f01fc7 f02475 f027a0 f02f4b f02fba f040d9 f05cd5 f0766f f07807 f07960 f0989d f099b6 "
        "f099bf f0a35a f0b0e7 f0b3ec f0b479 f0c1f1 f0c371 f0c725 f0cba1 f0d1a9 f0d31f f0d635 "
        "f0d793 f0dbe2 f0dbf8 f0dce2 f0ee7a f0f61c f40616 f40e01 f40f24 f41ba1 f421ca f431c3 "
        "f433b7 f434f0 f437b7 f439a6 f45293 f45c89 f465a6 f478ac f481c4 f4a1a6 f4a310 f4afe7 "
        "f4b599 f4beec f4cbe7 f4d488 f4dbe3 f4e8c7 f4f15a f4f951 f4fe3e f80377 f81093 f81e49 "
        "f81edf f82793 f82ae2 f82d7c f83880 f84288 f84d89 f84e73 f86214 f8665a f86fc1 f871a6 "
        "f873df f87d76 f887f1 f895ea f8b1dd f8c3cc f8cb15 f8d3f0 f8e252 f8e5ce f8e94e f8f58c "
        "f8ffc2 fc183c fc1d43 fc253f fc2a9c fc315d fc47d8 fc4ea4 fc5557 fc66cf fc8827 fc9ca7 "
        "fc9dd2 fca5c8 fcaa81 fcb214 fcb6d8 fcd848 fce26c fce998 fcfc48 "
    ),
    "Google": (
        "001a11 00f620 04006e 04c8b0 088bc8 089e08 08b4b1 0cc413 10d9a2 14223b 14c14e 1c53f9 "
        "1cf29a 201f3b 203389 20dfb9 20f094 240588 242934 24952f 24e50f 28bd89 30e044 30fd38 "
        "343916 34c7e9 34ddcc 3886f7 388b59 38eec4 3c286d 3c3174 3c5ab4 3c8d20 40a44a 44070b "
        "441030 44bb3b 48d6d5 4c80fb 546009 546749 582429 58cb52 5c337b 60415a 60706c 60b76e "
        "649d38 68f017 70287d 703acb 747446 7c19e3 7c2ebd 7cd95c 84a824 883d24 88541f 88c344 "
        "900cc8 90cafa 941dd4 944560 9495a0 94eb2c 94fc9a 983a1f 9898fb 98d293 9c4f5f a0b15c "
        "a47733 a8fb45 ac3eb1 ac6784 ace6bb b02a43 b06a41 b09cb2 b0d5fb b0e4d5 b41324 b423a2 "
        "b87bd4 b8db38 b8f4a4 bcdf58 c01c6a c82add cca7c1 ccf411 d43a2c d4f547 d86c63 d88c79 "
        "d8eb46 daa119 dce55b e01adf e45e1b e4f042 e84eba e8d52b f05c77 f072ea f0ef86 f0f832 "
        "f40304 f47d8f f4f5d8 f4f5e8 f80ff9 f81a2b f88fca fc4116 fc915d "
    ),
    "索尼": (
        "000095 00014a 00041f 000ad9 000e07 000fde 0012ee 001315 0013a9 0015c1 001620 0016b8 "
        "001813 001963 0019c5 001a75 001a80 001b59 001ca4 001d0d 001d28 001dba 001e45 001edc "
        "001fa7 001fe4 00219e 002298 0022a6 002345 0023f1 00248d 0024be 0024ef 0025e7 00d9d1 "
        "00e421 00eb2d 045d4b 04f778 080046 0c7043 0cfe45 104fa8 143fa6 18002d 1c7b21 205476 "
        "2421ab 280dfc 283f69 2840dd 2c97ed 2c9e00 2ccc44 3017c8 303926 307512 30a8db 30f9ed "
        "38184c 387862 3c01ef 3c0771 3c38f4 402ba1 4040a7 40b837 44746c 44d4e0 4c21d0 50125c "
        "50b03b 54263d 544249 5453ed 54e6fd 58170c 581862 584822 5c843c 5c9666 5cb524 68286c "
        "68764f 6c0e0d 6c23b9 6cb227 702605 70662a 709e29 78843c 78c881 78e04d 8099e7 8400d2 "
        "848edf 84c7ea 84e657 88c9e8 8c6422 904748 90c115 94ce2c 94db56 98fa2e 9c37cb 9c5cf9 "
        "a0e453 a8e3ee ac800a ac9b0a b40ad8 b41f4d b4527d b4527e b8f934 bc3329 bc60a7 bc6e64 "
        "c0151b c43abe c84aa0 c863f1 cc988b d05162 d4389c d4f7d5 d8d43c e063e5 e86e3a ec748c "
        "f0bf97 f46412 f8461c f84e17 f8d0ac fc0fe6 fcca40 fcf152 "
    ),
    "诺基亚": (
        "0002ee 000be1 000eed 000fbb 0010b3 00119f 001262 001370 0013fd 0014a7 00152a 0015a0 "
        "0015de 00164e 0016bc 00174b 0017b0 00180f 001842 00188d 0018c5 00192d 00194f 001979 "
        "00198f 0019b7 001a16 001a89 001adc 001b33 001baf 001bee 001c35 001c9a 001cd4 001cd6 "
        "001d3b 001d6e 001d98 001de9 001dfd 001e3a 001e3b 001ea3 001ea4 001f00 001f01 001f5c "
        "001f5d 001fde 001fdf 002108 002109 0021aa 0021ab 0021fc 0021fe 002265 002266 0022fc "
        "0022fd 0023b4 002403 002404 00247c 00247d 002547 002548 0025cf 0025d0 002668 002669 "
        "0026cc 003126 004043 005e0c 006168 0077e4 007839 00bd3a 00d0f6 00e003 0425f0 043d6e "
        "045665 045a95 04a526 04a82a 04c241 04f128 08299e 08474c 0847d0 089bb9 089c86 0c354f "
        "0c3623 0c4b48 0c54b9 0c7c28 0c8832 0cc66a 0cddef 1005e1 104738 107bce 108a7b 109826 "
        "10e878 10f9ee 140f42 141826 143605 143e60 1455b9 147bac 14c126 181456 1814ae 184e03 "
        "185345 185b00 1886ac 1886c3 18c300 18e215 1c2a8b 1c3b62 1cea1b 203956 205e97 207852 "
        "20d607 20de1e 20e09c 20f44f 242124 2478ef 24de8a 24f68d 2803e6 2847aa 286fb9 2874f5 "
        "28d1af 2c5a05 2c6f37 2cc1f4 2ccc15 2cd2e7 3000fc 302364 303855 30fe31 347e39 34aa99 "
        "34c803 34ce69 38192f 3839dd 38521a 38a067 3c155a 3c189f 3c1a65 3c25d7 3c363d 3cbd69 "
        "3cc243 3cf72a 40486e 405582 407a80 407c7d 409b21 40a53b 40e1e4 40e4c6 4422aa 44917c "
        "44ce1d 48417b 48dcfb 48ec5b 48f7f1 48f8e1 4c2113 4c2578 4c62cd 4c6af6 4c7f62 4cc94f "
        "4cd3af 500238 502d1d 503d7f 504061 50523b 50a0a4 50e0ef 544408 547975 549f06 54fa96 "
        "5807f8 58306e 5c57c8 5c76d5 5c8382 5ce7a0 608fa4 609849 60a8fe 60c9aa 60d89c 645647 "
        "64d315 64dbf7 68a34f 68ab09 68ddd9 6c0d34 6c22f7 6c6286 6c9188 6c9b02 6ca780 6ca928 "
        "6caee3 6cc4d5 6ce907 6cf712 702526 708d09 7411a0 748a28 78034f 781735 781f7c 782eef "
        "783486 783ea1 78923e 78bb5c 78ca04 78f9b4 7c41a2 7c8530 7caf77 80501b 80ab4d 80b946 "
        "84262b 8439fc 846991 846ebc 84dbfc 8818f1 8844f6 88517a 88b362 8c0c87 8c7a00 8c83df "
        "8c90d3 8cf773 903aa0 9075bc 90a365 90c119 90cf15 90d20b 90ece3 90f04c 940070 941787 "
        "942053 943af0 944fdb 945dbf 94aa07 94abfe 94b819 94e98c 94ee9f 980a4b 98865d 98b039 "
        "9c1874 9c47f4 9c4a7b 9c5467 9ca389 9ccad9 9ce041 9cf155 a028ed a04e04 a067d6 a071a9 "
        "a091ca a09cc2 a0c98b a0f419 a0fffd a40853 a47760 a47b2c a481ee a492cb a4bd7e a4e31b "
        "a4e731 a4fca1 a4ff95 a81378 a82316 a824b8 a83e0e a84481 a87b39 a87e33 a89ad7 a8cc6f "
        "a8e018 a8e5ec a8fb40 ac5775 ac606f ac6460 ac81f3 ac8fa9 ac8ff8 ac932f b0358d b05ce5 "
        "b0700d b0754d b0d1d6 b41d62 b4636f b81904 b851a9 b8977a b8d5ad bc024a bc1541 bc515f "
        "bc52b4 bc6b4d bc8d0e bc9388 bcc436 bcc6db c010b1 c014b8 c02e1d c038f9 c04121 c0544d "
        "c064c6 c4084a c43884 c83d97 c8727e c8979f c8d10b c8df7c cc58c7 cc5eff cc66b2 cc874a "
        "cc89fd cc9eca ccdede cced21 d0484f d0db32 d44d77 d45d42 d49398 d4b6c9 d4c1fc d4cbaf "
        "d4e33f d82a7e d87533 d89ac1 d8efcd dc3ef8 dc8d8a dc9fa4 dca120 dcb082 dcc793 dcd9ae "
        "dcf110 e01f2b e01f34 e01fed e02967 e09e2d e0a670 e0cb19 e42b79 e44164 e4729d e48184 "
        "e4d436 e4ec10 e8150e e886cf e89363 e89f39 e8cba1 e8f375 e8f8d0 ec0c96 ec4269 ec8e12 "
        "ec9b5b ecf35b f06c73 f0b11d f48e09 f4f5a5 f81308 f82111 f82229 f85c4d f85f2a f89b6e "
        "f8adcb f8bae6 fc1ca1 fc2faa fc4a47 fc923b fce557 "
    ),
    "HTC": (
        "00092d 002376 00eebd 04c23e 188796 1cb094 2c8a72 38e7d8 404e36 502e5c 64a769 74f61c "
        "7c6193 800184 807abf 847a88 902155 90e7c4 980d2e a0f450 a826d9 ac3743 b4cef6 bccfcc "
        "d40b1a d4206d d8b377 e899c4 f8db7f "
    ),
    "华硕": (
        "00040f 000c6e 000ea6 00112f 0011d8 0013d4 0015f2 001731 0018f3 001a92 001bfc 001d60 "
        "001e8c 001fc6 002215 002354 00248c 002618 00e018 04421a 049226 04d4c4 04d9f5 08606e "
        "086266 08bfb8 0c9d92 107b44 107c61 10bf48 10c37b 14dae9 14dda9 1831bf 1c872c 1cb72c "
        "20cf30 244bfe 2c4d54 2c56dc 2cfda1 305a3a 3085a9 30c599 3497f6 382c4a 38d547 3c7c3f "
        "40167e 40b076 4440ab 485b39 4cedfb 50465d 50ebf6 5404a6 54a050 581122 6045cb 60a44c "
        "60cf84 704d7b 708bcd 74d02b 7824af 7c10c9 88d7f6 90e6ba 9c5c8e a036bc a0ad9f a85e45 "
        "ac220b ac9e17 b06ebf b082e2 bcaec5 bcbf2e bcee7b bcfce7 c86000 c87f54 cc28aa d017c2 "
        "d45d64 d850e6 e03f49 e0cb4e e89c25 f02f74 f07959 f46d04 f832e4 fc3497 fcc233 "
    ),
    "戴尔": (
        "000097 000144 00065b 000874 000bdb 000d56 000f1f 001143 00123f 001248 001372 001422 "
        "001530 0015c5 0016f0 00188b 0019b9 001aa0 001c23 001d09 001e4f 001ec9 002170 00219b "
        "002219 0023ae 0024e8 002564 0025bd 0026b9 004e01 006048 00b0d0 00be43 00c04f 0464fa "
        "04bf1b 04ef61 08001b 089204 0c29ef 106530 107d1a 109819 109836 141877 149ecf 14b31f "
        "14feb5 180373 185a58 1866da 18a99b 18dbf2 18fb7b 1c4024 1c721d 20040f 204747 208810 "
        "2453ed 246e96 247152 24b6fd 2800af 28f10e 2cea7f 30d042 3417eb 3448ed 34735a 3479df "
        "34e6d7 381428 38ff59 3c25f8 3c2c30 405cfd 40ba09 44a842 484d7e 4890f0 4c7625 4cc5d9 "
        "4cd717 4cd98f 509a4c 544810 549f35 54bf64 588a5a 5c260a 5cf9dd 601895 605b30 64006a "
        "64b94e 684f64 6c2b59 6c3c8c 70b5e8 747827 74867a 7486e2 74e6e2 782bcb 7845c4 78ac44 "
        "7cc95a 801844 842b2b 845c31 847beb 848f69 886fd4 8c04ba 8c47be 8ccf09 8ce9ff 8cec4b "
        "908d6e 90b11c 94105a 9840bb 989096 98e743 a02919 a41f72 a44cc8 a4badb a4bb6d a83ca5 "
        "a89969 ac1a3d ac91a1 acb480 b04f13 b07b25 b083fe b44506 b4e10f b4e9b8 b82a72 b88584 "
        "b8ac6f b8ca3a b8cb29 bc305b c025a5 c03eba c0470e c45ab1 c4cbe1 c4d6d3 c81f66 c84bd6 "
        "c8f750 cc483a cc96e5 ccc5e5 d0431e d0460c d067e5 d08e79 d09466 d0c1b5 d481d7 d4a2cd "
        "d4ae52 d4bed7 d4bed9 d89ef3 d8d090 dcf401 e0d848 e0db55 e4434b e454e8 e4b97a e4f004 "
        "e8655f e8b265 e8b5d0 e8cf83 ec2a72 ecf4bb f01faf f04da2 f0d4e2 f40270 f48e38 f4ee08 "
        "f884d0 f8b156 f8bc12 f8cab8 f8db88 fc4cea "
    ),
    "惠普": (
        "0001e6 0001e7 0002a5 0004ea 000802 000883 0008c7 000a57 000b86 000bcd 000d9d 000e7f "
        "000eb3 000f20 000f61 001083 0010e3 00110a 001185 001279 001321 001438 0014c2 001560 "
        "001635 001708 0017a4 001871 0018fe 0019bb 001a1e 001a4b 001b78 001cc4 001e0b 001f29 "
        "00215a 002264 00237d 00246c 002481 0025b3 002655 00306e 0030c1 004e35 00508b 0060b0 "
        "0068eb 00805f 0080a0 009c02 00c84e 00fd45 040973 040e3c 047179 04bd88 080009 081814 "
        "082e5f 089734 08f1ea 0c12ad 0c37f7 0c975f 101d6e 101f74 104f58 10604b 1062e5 10b676 "
        "10e7c6 1402ec 1458d0 147649 147e19 14abec 14cb19 186024 186472 187a3b 18a905 18d3cf "
        "18db88 1c28af 1c3003 1c98ec 1cc1de 204c03 20677c 209cb4 20a6cd 2462ce 246a0e 24be05 "
        "24dec6 24f27f 24fbe3 288023 28924a 28c5c8 28de65 2c233a 2c27d7 2c4138 2c44fd 2c58b9 "
        "2c59e5 2c768a 30138b 301c22 3024a9 303fbb 308d99 30e171 30f65d 34033d 343a20 3464a9 "
        "348a12 34c515 34fcb9 3810f0 3816b3 3817c3 3821c7 3822e2 3863bb 389e4c 38bd7a 38ca84 "
        "38eaa7 3c4a92 3c5282 3ca82a 3cd92b 3ce86e 40a8f0 40b034 40b93c 40e3d6 441244 441ea1 "
        "443192 4448c1 445bed 480020 480fcf 482f6b 484ae9 489ebd 489ecb 48b4c3 48ba4e 48df37 "
        "48ea62 4caea3 4ccf7c 4cd546 4cd587 5065f3 508140 50e4e0 54778a 548028 54d7e3 54f0b1 "
        "5820b1 586d0c 5c60ba 5c8a38 5ca47d 5cb901 5cba2c 5ced8c 6025ed 6026ef 643150 644ed7 "
        "645106 64e881 6828cf 685134 68b599 6c02e0 6c0b5e 6c3be5 6cc217 6cc49f 6cf37f 70106f "
        "703a0e 705a0f 709620 743cde 74460d 7446a0 749e75 74da78 784859 78acc0 78e3b5 78e7d1 "
        "7c4d8f 7c573c 7c5758 7ca62a 7ca8ec 8030e0 808db7 80c16e 80ce62 80e82c 842afd 843497 "
        "846993 84a93e 84d47e 88225b 882510 883a30 8851fb 88e9a4 8c7909 8c85c1 8cdcd4 9020c2 "
        "904c81 9051f8 941882 943fc2 9440c9 9457a5 9460d5 946424 94b40f 94f128 94ff06 984be1 "
        "988f00 98e7f4 98f2b3 9c1c12 9c3708 9c7bef 9c8cd8 9c8e99 9cb654 9cbca6 9cdab7 9cdc71 "
        "a01d48 a025d7 a02bb8 a0481c a08cfd a0a001 a0b3cc a0d3c1 a40e75 a43fa7 a45d36 a852d4 "
        "a85bf7 a8b13b a8ba25 a8bd27 ac162d aca31e ace2d3 acf466 b00cd1 b01f8c b0227a b05ada "
        "b05cda b0a5b3 b0b867 b45d50 b47af1 b499ba b4b52f b4b686 b4e25b b83184 b8374b b837b2 "
        "b83865 b83a5a b86ce0 b88303 b88788 b8af67 b8d4e7 bc0ff3 bc9fe4 bcd7a5 bce92f bceafa "
        "c01803 c4346b c46516 c85acf c8b5ad c8cbb8 c8d3ff c8d9d2 cc3e5f cc88c7 ccd083 d015a6 "
        "d04dc6 d06726 d07e28 d0ad08 d0bf9c d0d3e0 d41972 d48564 d4c9ef d4e053 d4e071 d4f5ef "
        "d85cfe d89403 d89d67 d8b1de d8c7c8 d8d385 dc4a3e dc680c dcb7ac dcb87d e0071b e070ea "
        "e073e7 e4115b e4de40 e4e749 e81098 e81ca5 e82689 e83935 e8d8d1 e8f724 ec0273 ec1b5f "
        "ec33cc ec50aa ec6794 ec7cba ec8eb5 ec9a74 ec9b8b ecb1d7 ecb293 ecebb8 ecfcc6 f01aa0 "
        "f04ea4 f05c19 f061c0 f0921c f0d018 f40343 f42e7f f430b9 f43909 f49ab1 f4ce46 f4e1fc "
        "f80dac f860f0 f8b46a f8edfc fc15b4 fc3fdb fc7ff1 "
    ),
    "微软": (
        "0003ff 000d3a 00125a 00155d 0017fa 001dd8 002248 0025ae 0050f2 042728 08357d 0c1b7b "
        "0c3526 0c413e 0ce725 102f6b 107a2a 10c735 149a10 14cb65 1c1adf 1c8f0c 201642 206274 "
        "20a99b 2816a8 281878 28ea0b 2c2997 2c5491 300d43 3059b7 38256b 3833c5 38563d 38f23e "
        "3c8375 3cfa06 401277 408e2c 441622 485073 487b2f 4886e8 4c0bbe 4c3bdf 501ac5 544c8a "
        "587961 5882a8 5cba37 5cca1a 6045bd 607edd 642f4f 686ce6 68f7d8 6c1544 6c2483 6c2779 "
        "6c5d3a 6c8fb5 70a8a5 70bc10 70f8ae 74761f 74c412 74d809 74e28c 74e517 78862e 7c1e52 "
        "7c6d12 7cc0aa 7ced8d 80c5e6 845733 8463d6 84b1e2 9020d7 906aeb 949aa9 985fd3 987a14 "
        "9c6c15 9caa1b a04a5e a085fc a4516f a88c3e ac8ebd b4ae2b b4e1c4 b831b5 b84fd5 b85c5c "
        "b8ba66 bc8385 c0335e c0d6d5 c461c7 c49ded c4c00a c4cb76 c83f26 c89665 ca125c cc0dcb "
        "cc60c8 cc7645 ccaa00 ccb0b3 d0929e d48f33 d8e2df dc9840 dcb4c4 e0dd4b e42aac e498d1 "
        "e4fade e4fb1e e4fed4 e8a72f e8f673 ec4684 ec59e7 ec8350 f01dbc f06e0b f46ad7 f8a986 "
        "fc8c11 "
    ),
    "树莓派": (
        "28cdc1 2ccf67 3a3541 88a29e 98fe54 b827eb d83add dca632 e45f01 "
    ),
    "TP-Link": (
        "000aeb 001478 0019e0 001d0f 002127 0023cd 002586 002719 003192 005f67 040f66 04c845 "
        "04f9f8 081f71 085700 0c4b54 0c722c 0c8063 0c8268 0cef15 1027f5 105a95 10feed 147590 "
        "148692 14cc20 14cf92 14d864 14e6e4 14ebb6 186945 18a6f7 18d6c7 18f22c 1c3bf3 1c4419 "
        "1c61b4 1cf3a3 1cfa68 202351 203626 206be7 20dce6 20e15d 242fd0 245a5f 246968 282cb2 "
        "2887ba 289104 28ee52 2c79be 306893 30b49e 30b5c2 30de4b 30fc68 3460f9 349672 34b126 "
        "34bcc3 34e894 34f716 388345 3c06a7 3c46d8 3c52a1 3c64cf 3c6a48 3c6ad2 3c7895 3c846a "
        "40169f 403f8c 409595 40ae30 40c03a 40ed00 446690 44b32d 480eec 482254 485f08 487d2e "
        "48c381 4c10d5 503dd1 503eaa 5091e3 50bd5f 50c7bf 50d4f7 50fa84 547595 54a703 54af97 "
        "54c80f 54d299 54e6fc 54eb06 58044f 584120 58d812 5c628b 5c63bf 5c899a 5ca64f 5ca6e6 "
        "5ce931 60156f 60292b 6032b1 603a7c 6083e7 60a3e3 60a4b7 60e327 645601 6466b3 646e97 "
        "647002 687724 687ff0 68bae6 68ddb7 68ff7b 6c4cbc 6c5ab0 6cb158 6ce873 704f57 7405a5 "
        "743989 74da88 74ea3a 74fece 782051 7844fd 78605b 788cb5 78a106 78c05a 7c8bca 7cb59b "
        "7cc2c6 7cf17e 803c04 808917 808f1d 80ae54 80ea07 8416f9 84b890 84d81b 882593 889986 "
        "8c210a 8c86dd 8c902d 8ca6df 901f94 909a4a 90ae1b 90f652 940c6d 94d9b3 94ef50 98038e "
        "98254a 984827 9897cc 98ba5f 98dac4 98ded0 9c216a 9c4782 9c5322 9ca2f4 9ca615 a0f3c1 "
        "a41a3a a42bb0 a8154d a82948 a829dc a842a1 a8574e a86e84 ac15a2 ac84c6 aca7f1 b01921 "
        "b0487a b04e26 b09575 b0958e b0a7b9 b0be76 b0d4e6 b45bd1 b4b024 b4c0c3 b8f883 b8fbb3 "
        "bc071d bc4699 bcd177 bcd849 c006c3 c025e9 c03a55 c04a00 c06118 c076b3 c0c9e3 c0e42d "
        "c46e1f c47154 c4e984 cc08fb cc32e5 cc3429 cc68b6 ccbabd d02791 d03745 d05d01 d076e7 "
        "d0c7c0 d4016d d46e0e d4d6df d807b6 d80d17 d8150d d84489 d84732 d85d4c d8f12e dc0077 "
        "dc6279 dcfe18 e005c5 e0280a e0d362 e443cf e4c32a e4d332 e4fac4 e848b8 e894f6 e8de27 "
        "ec086b ec172f ec26ca ec6073 ec750c ec888f ecb931 f0090d f0a731 f0f336 f42a7d f42adc "
        "f46d2f f483cd f4848d f4ec38 f4f26d f4f50b f81a67 f86fb0 f88c21 f8c903 f8ce21 f8d111 "
        "fcd733 "
    ),
    "水星": (
        "004bf3 005cc2 044ba5 10634b 1c60de 24698e 386b1c 44f971 488ad2 4c7766 4c83fe 4cb7e0 "
        "503aa0 508965 5cde34 640dce 6c5940 8cf228 90769f bc54fc bc5ff6 c0252f c0a5dd c8e7d8 "
        "d02516 d48409 e4f3f5 f4ee14 "
    ),
    "腾达": (
        "0495e6 0840f3 0c8509 186fa7 500ff5 502b73 50da9e 5838dc 58d9d5 74ddf0 809fe4 8c0528 "
        "8c44bb ac4e74 b0dfc1 b40f3b b83a08 bc6c96 c83a35 cc2d21 d83214 e86301 e865d4 "
    ),
    "H3C": (
        "000fe2 002389 00bed5 00ddb6 0440a9 04896d 04a959 04d7a5 083a38 083be9 08688d 0c2779 "
        "0c3afa 0cda41 101965 103f8c 105eae 1090fa 109f4f 10b65e 14517e 148477 14962d 182162 "
        "18c009 1c9468 1cab34 2419a5 24ba79 28c97a 28e424 2c4c7d 2ce187 305f77 307bac 30809b "
        "30b037 30c6d7 30f527 346b5b 34ca81 34dc99 3822d6 3890fe 3891d5 3897d6 38a91c 38ad8e "
        "38adbe 3c8c40 3cd2e5 3ce5a6 3cf5cc 40734d 4077a9 40fe95 441afa 447609 487397 487ada "
        "48bd3d 4ce20c 4ce9e4 5098b8 50da00 542bde 54c6ff 5866ba 586ab1 58b38f 58c7ac 5ca721 "
        "5cc999 5cdd70 5cf796 600b03 60da83 60db15 642fc7 681977 689320 6c8720 6ce2d3 6ce5f7 "
        "702ad7 703aa6 703d15 7057bf 708185 70baef 70c6dd 70f96d 741b13 741f4a 74258a 743a20 "
        "7449d2 74504e 7485c4 74adcb 74d6cb 74eac8 74eacb 782c29 78a13e 78aa82 78ed25 7c1795 "
        "7c1e06 7c6ad7 7c7a3c 7cde78 80616c 80e455 80f62e 84413c 846569 84d931 882a5e 88df9e "
        "8c946a 8c96a5 900a75 9023b4 903f86 905d7c 90742e 90e710 90f7b2 94282e 94292f 943bb0 "
        "94a6d8 94a748 982044 9884c1 98a92d 98c5b3 98f181 9c061b 9c0971 9c54c2 9ce895 a069d9 "
        "a4fa76 a8c98a ac7409 acce92 b04414 b0f963 b4d7db b845f4 b8d4f7 bc2247 bc2492 bc31e2 "
        "bc5a34 bcd0eb c40778 c4c063 c4cad9 d0792f d425de d461fe d4a23d d8d7f3 dc6555 dcda80 "
        "e48429 e815fe e878ee eccd4c ecda59 f01090 f47488 f4e975 f8388d fc609b "
    ),
    "锐捷": (
        "0011ad 00749c 105f02 10823d 14144b 28d0f5 300d9e 4881d4 4c4968 541651 5423e3 58696c "
        "58b4bb 7042d3 70856c 7085c4 7408aa 78ecb5 800588 8cdd30 984a6b 9c2ba6 9cce88 c0a476 "
        "c0b8e6 c470ab c4b25b c8cd55 ccdf02 d43127 d8332a e05d54 ecb970 f0748d fc599f "
    ),
    "Ubiquiti": (
        "00156d 002722 0418d6 0cea14 18e829 1c0b8b 1c6a1b 245a4c 24a43c 28704e 2ce5bd 44d9e7 "
        "58d61f 602232 682e3c 687251 68d79a 6c63f8 70a741 7483c2 74acb9 74f92c 74fa29 784558 "
        "788a20 802aa8 847848 8c3066 8cede1 9041b2 942a6f 9c05d6 a4f8ff a89c6c ac8ba9 b4fbe4 "
        "cc35d9 d021f9 d489c1 d8b370 d8c262 dc9fdb e063da e43883 f09fc2 f492bf f4e2c6 fcecda "
    ),
    "网件": (
        "00095b 000fb5 00146c 00184d 001b2f 001e2a 001f33 00223f 0024b2 0026f2 008ef2 04a151 "
        "08028e 0836c9 08bd43 100c6b 100d7f 10da43 1459c0 200cc8 204e7f 20e52a 288088 289401 "
        "28c68e 2c3033 2cb05d 30469a 3498b5 3894ed 3c3786 405d82 4494fc 44a56e 4c60de 504a6e "
        "506a03 54077d 6cb0ce 6ccdd6 744401 78d294 803773 80cc9c 841b5e 8c3bad 8cf67d 941865 "
        "943b22 94a67e 9c3dcf 9cc9eb 9cd36d a00460 a021b7 a040a0 a06391 a42b8c b03956 b07fb9 "
        "b0b98a bca511 c03f0e c0ffd4 c40415 c43dc7 c8102f c89e43 cc40d0 dcef09 e0469a e046ee "
        "e091f5 e0c250 e4f4c6 e8fcaf f87394 "
    ),
    "D-Link": (
        "00055d 000d88 000f3d 001195 001346 0015e9 00179a 00195b 001b11 001cf0 001e58 002191 "
        "0022b0 002401 00265a 0050ba 0080c8 00ad24 04bad6 085a11 0c0e76 0cb6d2 1062eb 10bef5 "
        "14d64d 180f76 1c5f2b 1c7ee5 1caff7 1cbdb9 28107b 283b82 34029c 340804 340a33 3c1e04 "
        "3c3332 4086cb 409bcd 48ee0c 54b80a 58d56e 5cd998 60634c 642943 6c198f 6c7220 7062b8 "
        "74dada 78321b 78542e 7898e8 802689 84c9b2 8876b9 908d78 9094e4 9cd643 a09f7a a0a3f0 "
        "a0ab1b a42a95 a8637d acf1df b0c554 b437d8 b8a386 bc0f9a bc2228 bcf685 c0a0bb c412f5 "
        "c4a81d c4e90a c8787d c8be19 c8d3a3 ccb255 d032c3 d8fee3 dceae7 e01cfc e46f13 e8cc18 "
        "ec2280 ecade0 f07d68 f0b4d2 f48ceb f8e903 fc7516 "
    ),
    "思科": (
        "00000c 000142 000143 000163 000164 000196 000197 0001c7 0001c9 000216 000217 00023d "
        "00024a 00024b 00027d 00027e 0002b9 0002ba 0002fc 0002fd 000331 000332 00036b 00036c "
        "00039f 0003a0 0003e3 0003e4 0003fd 0003fe 000427 000428 00044d 00044e 00046d 00046e "
        "00049a 00049b 0004c0 0004c1 0004dd 0004de 000500 000501 000531 000532 00055e 00055f "
        "000573 000574 00059a 00059b 0005dc 0005dd 000628 00062a 000652 000653 00067c 0006c1 "
        "0006d6 0006d7 0006f6 00070d 00070e 00074f 000750 00077d 000784 000785 0007b3 0007b4 "
        "0007eb 0007ec 000820 000821 00082f 000830 000831 000832 00087c 00087d 0008a3 0008a4 "
        "0008c2 0008e2 0008e3 000911 000912 000943 000944 00097b 00097c 0009b6 0009b7 0009e8 "
        "0009e9 000a41 000a42 000a8a 000a8b 000ab7 000ab8 000af3 000af4 000b45 000b46 000b5f "
        "000b60 000b85 000bbe 000bbf 000bfc 000bfd 000c30 000c31 000c41 000c85 000c86 000cce "
        "000ccf 000d28 000d29 000d65 000d66 000dbc 000dbd 000dec 000ded 000e08 000e38 000e39 "
        "000e83 000e84 000ed6 000ed7 000f23 000f24 000f34 000f35 000f66 000f8f 000f90 000ff7 "
        "000ff8 001007 00100b 00100d 001011 001014 00101f 001029 00102f 001054 001079 00107b "
        "0010a6 0010f6 0010ff 001120 001121 00115c 00115d 001192 001193 0011bb 0011bc 001200 "
        "001201 001217 001243 001244 00127f 001280 0012d9 0012da 001310 001319 00131a 00135f "
        "001360 00137f 001380 0013c3 0013c4 00141b 00141c 001469 00146a 0014a8 0014a9 0014bf "
        "0014f1 0014f2 00152b 00152c 001562 001563 0015c6 0015c7 0015f9 0015fa 001646 001647 "
        "00169c 00169d 0016b6 0016c7 0016c8 00170e 00170f 00173b 001759 00175a 001794 001795 "
        "0017df 0017e0 00180a 001818 001819 001839 001868 001873 001874 0018b9 0018ba 0018f8 "
        "001906 001907 00192f 001930 001947 001955 001956 0019a9 0019aa 0019e7 0019e8 001a2f "
        "001a30 001a6c 001a6d 001a70 001aa1 001aa2 001ae2 001ae3 001b0c 001b0d 001b2a 001b2b "
        "001b53 001b54 001b67 001b8f 001b90 001bd4 001bd5 001bd7 001c0e 001c0f 001c10 001c57 "
        "001c58 001cb0 001cb1 001cf6 001cf9 001d45 001d46 001d70 001d71 001d7e 001da1 001da2 "
        "001de5 001de6 001e13 001e14 001e49 001e4a 001e6b 001e79 001e7a 001ebd 001ebe 001ee5 "
        "001ef6 001ef7 001f26 001f27 001f6c 001f6d 001f9d 001f9e 001fc9 001fca 00211b 00211c "
        "002129 002155 002156 0021a0 0021a1 0021be 0021d7 0021d8 00220c 00220d 00223a 002255 "
        "002256 00226b 002290 002291 0022bd 0022be 0022ce 002304 002305 002333 002334 00235d "
        "00235e 002369 0023ab 0023ac 0023be 0023ea 0023eb 002413 002414 002450 002451 002497 "
        "002498 0024c3 0024c4 0024f7 0024f9 00252e 002545 002546 002583 002584 00259c 0025b4 "
        "0025b5 00260a 00260b 002651 002652 002698 002699 0026ca 0026cb 00270c 00270d 002790 "
        "0027e3 0029c2 002a10 002a6a 002cc8 002f5c 003019 003024 003040 003071 003078 00307b "
        "003080 003085 003094 003096 0030a3 0030b6 0030f2 003217 00351a 0038df 003a7d 003a98 "
        "003a99 003a9a 003a9b 003a9c 003c10 00400b 004096 0041d2 00425a 004268 00451d 00500b "
        "00500f 005014 00502a 00503e 005050 005053 005054 005073 005080 0050a2 0050a7 0050bd "
        "0050d1 0050e2 0050f0 00562b 0057d2 00596c 0059dc 005d73 005f86 006009 00602f 00603e "
        "006047 00605c 006070 006083 0062ec 006440 006bf1 006cbc 007278 007686 00778d 007888 "
        "007e95 0081c4 00841e 008731 008764 008a96 008e73 00900c 009021 00902b 00905f 00906d "
        "00906f 009086 009092 0090a6 0090ab 0090b1 0090bf 0090d9 0090f2 009ad2 009e1e 00a289 "
        "00a2ee 00a38e 00a3d1 00a5bf 00a6ca 00a742 00aa6e 00af1f 00b04a 00b064 00b08e 00b0c2 "
        "00b0e1 00b1e3 00b670 00b771 00b8b3 00bc60 00be75 00bf77 00c164 00c1b1 00c88b 00cae5 "
        "00ccfc 00d006 00d058 00d063 00d079 00d090 00d097 00d0ba 00d0bb 00d0bc 00d0c0 00d0d3 "
        "00d0e4 00d0ff 00d6fe 00d78f 00da55 00defb 00df1d 00e014 00e01e 00e034 00e04f 00e08f "
        "00e0a3 00e0b0 00e0f7 00e0f9 00e0fe 00e16d 00eabd 00ebd5 00eeab 00f28b 00f663 00f82c "
        "00fcba 00fd22 00fec8 042ae2 0430fa 045fb9 046273 046c9d 0476b0 04a741 04bd97 04c5a4 "
        "04dad2 04e387 04eb40 04fe7f 080fe5 081735 081ff3 0845d1 084fa9 084ff9 08638a 086a0b "
        "08711c 087b87 088039 0896ad 089707 08a7e9 08cc68 08cca7 08d09f 08ecf5 08f1b3 08f3fb "
        "08f4f0 0acd8f 0c1167 0c2643 0c2724 0c6803 0c72fb 0c75bd 0c7bc8 0c8525 0c8ddb 0c9aac "
        "0caf31 0cd0f8 0cd5d3 0cd996 0cf5a4 1005ca 1006ed 105725 105f49 108ccf 1096c6 10a829 "
        "10b3c6 10b3d5 10b3d6 10bd18 10e376 10e676 10ea59 10f311 10f920 14169d 141923 148473 "
        "149f43 14a2a0 14bc68 14e22a 18339d 18550f 185933 1859f5 188090 188b45 188b9d 189c5d "
        "18e4f3 18e728 18ef63 18f935 1c17d3 1c1d86 1c2226 1c6a7a 1c84a6 1caa07 1cd1e0 1cdea7 "
        "1cdf0f 1ce587 1ce6c7 1ce85d 1cfc17 200bc5 203706 203a07 204c9e 20aa4b 20bbc0 20cc27 "
        "20cfae 20dbea 20f120 2401c7 24161b 24169d 242a04 2436da 24374c 246c84 247121 24767d "
        "247e12 24813b 24b657 24ba23 24d5e4 24d79c 24e9b3 2834a2 285261 286b5c 286f7f 2893fe "
        "28940f 28ac9e 28affd 28b591 28c7ce 2c01b5 2c0be9 2c1a05 2c3124 2c3311 2c36f8 2c3ecf "
        "2c3f0b 2c3f38 2c4f52 2c542d 2c5741 2c5a0f 2c658d 2c73a0 2c86d2 2ca2e5 2caba4 2cabeb "
        "2cd02d 2ce38e 2cf814 2cf89b 3001af 3037a6 303b49 308bb2 30e4db 30f70d 30fefa 341b2d "
        "3454ef 3456fe 34588a 345da8 346288 346f90 347069 34732d 348818 34a84e 34b883 34bdc8 "
        "34bdfa 34c3fd 34dbfd 34ed1b 34f8e7 380e4d 381c1a 382056 385f66 388479 3890a5 3891b7 "
        "38aa09 38c85c 38ed18 38fdf8 3c08f6 3c0e23 3c13cc 3c26e4 3c370c 3c410e 3c510e 3c5731 "
        "3c5ec3 3c8b7f 3cce73 3cdf1e 3cfeac 40017a 4006d5 400999 401482 4027a8 404244 405539 "
        "406792 40a6e8 40b5c1 40ce24 40f078 40f49f 40f4ec 4403a7 441a5c 442b03 445829 44643c "
        "448816 448dd5 44add9 44ae25 44b6be 44c20c 44d3ca 44e08e 44e4d9 4800b3 481ba4 481d70 "
        "482e72 484487 4870d4 487410 488002 488b0a 4891d5 48a170 48f8b3 4c0082 4c01f7 4c421e "
        "4c4e35 4c5d3c 4c710c 4c710d 4c776d 4c7a88 4c83de 4ca64d 4cbc48 4cc8a1 4cd0f9 4ce175 "
        "4ce176 4cec0f 5000e0 500604 5006ab 500f80 5017ff 501cb0 501cbf 502fa8 503955 503de5 "
        "504921 5057a8 505c88 5061bf 5067ae 507164 508789 50ba84 50f722 544a00 5451de 5475d0 "
        "54781a 547c69 547fee 5486bc 5488de 548aba 549fc6 54a274 54d46f 580a20 5835d9 58569f "
        "586d8f 588b1c 588d09 58971e 5897bd 58ac78 58bc27 58bfea 58df59 58f39c 5c0610 5c3192 "
        "5c3e06 5c5015 5c579b 5c5ac7 5c636c 5c64f1 5c710d 5c838f 5ca48a 5ca62d 5cb12e 5ce176 "
        "5cfc66 6026aa 602ad0 60735c 60a954 60b9c0 60d178 6400f1 640864 641225 64168d 643aea "
        "648f3e 649ef3 64a0e7 64ae0c 64d814 64d989 64e950 64f69d 64ff06 680489 6815e4 681c52 "
        "682c7b 683a1e 683b78 684992 687161 687909 687db4 687f74 6886a7 6887c6 6899cd 689ce2 "
        "689e0b 68bc0c 68bdab 68cae4 68d972 68e59e 68ee96 68efbd 6c0309 6c03b5 6c13d5 6c2056 "
        "6c29d2 6c310e 6c410e 6c416a 6c4ef6 6c4fa1 6c504d 6c5e3b 6c6cd3 6c710d 6c7db7 6c7f0c "
        "6c8bd3 6c8d77 6c9989 6c9ced 6cab05 6cb2ae 6cc3b2 6cd6e3 6cdd30 6cdea9 6cefbd 6cfa89 "
        "7001b5 700b4f 700f6a 70105c 7018a7 701f53 703509 70617b 70695a 706bb9 706d15 706e6d "
        "70708b 7079b3 707db9 708105 70a983 70b317 70bc48 70bd96 70c9c6 70ca9b 70d379 70da48 "
        "70db98 70df2f 70e422 70ea1a 70f096 70f35a 740c2e 7411b2 7426ac 74547d 74860b 7488bb "
        "748fc2 74a02f 74a2e6 74ad98 74dfb9 74e2e7 7802b1 780cf0 780f81 78119d 7824be 7864a0 "
        "78725d 788517 78baf9 78bc1a 78da6e 78f1c6 7c0ece 7c210d 7c210e 7c310e 7c62e7 7c69f6 "
        "7c8767 7c95f3 7cad4f 7cad74 7cb21b 7cb353 7cf880 80248f 80276c 802dbf 806132 806a00 "
        "80e01d 80e86f 840c6d 843dc6 845a3e 8478ac 847cee 847d7e 84802d 848a8d 848dc7 84b261 "
        "84b517 84b802 84dd84 84ebef 84f147 84ffc2 881544 881dfc 8843e1 884f59 885a92 887556 "
        "887abc 88908d 889cad 88f031 88f077 88fc5d 8c142a 8c1e80 8c44a5 8c604f 8c8442 8c8881 "
        "8c941f 8c9461 8cb50e 8cb64f 905671 9077ee 908593 908855 908a80 90972e 90e95e 90eb50 "
        "940d4b 9433d8 944667 94aef0 94d469 981888 98a2c0 98c400 98d7e1 98f04c 98fc11 9c098b "
        "9c3818 9c4dc2 9c4e20 9c5416 9c57ad 9c6697 9ca9b8 9cafca 9cd57d 9ce176 9ce330 a00f37 "
        "a0239f a0334f a03d6e a03d6f a04e8d a0554f a05911 a09351 a0a47f a0b439 a0bc6f a0c7d2 "
        "a0cf5b a0e0af a0ecf9 a0f849 a4004e a40cc3 a410b6 a411bb a41875 a44c11 a4530e a45630 "
        "a46c2a a46e17 a47806 a48873 a4934c a49700 a49bcd a4a24a a4a584 a4b239 a4b439 a4dcd5 "
        "a80c0d a8469d a84fb1 a89d21 a8b1d4 a8b456 ac17c8 ac2aa1 ac3a67 ac4a56 ac4a67 ac69cf "
        "ac7a56 ac7e8a aca016 acbcd9 acbdf7 acc3e5 acd31d acd400 acf2c5 acf5e6 b000b4 b01bfc "
        "b02680 b02b64 b07d47 b08bcf b08bd0 b08d57 b0907e b0a651 b0aa77 b0c53c b0faeb b40216 "
        "b41489 b44c90 b4a4e3 b4a8b9 b4cadd b4de31 b4df91 b4e9b0 b80756 b8114b b83861 b857d6 "
        "b8621f b8a377 b8ab61 b8b4c9 b8bebf b8c924 b8fe90 bc1665 bc16f5 bc26c7 bc2ce6 bc3340 "
        "bc4a56 bc5a56 bc671c bc8d1f bcabf5 bcb1d3 bcb30e bcc493 bcc810 bcd165 bcd295 bcdb09 "
        "bce712 bcf1f2 bcfaeb c014fe c0255c c02897 c02c17 c0582e c0626b c064e4 c067af c07bbc "
        "c08b2a c08c60 c0c1c0 c0c687 c0f87f c40acb c4143c c414a2 c418fc c444a0 c44606 c44b31 "
        "c44d84 c46413 c471fe c47295 c47d4f c47ee0 c48ba3 c4aa43 c4ab4d c4b239 c4b36a c4b9cd "
        "c4c603 c4d666 c4f7d5 c80084 c828e5 c834e5 c84709 c84c75 c8608f c86340 c878f7 c88234 "
        "c884a1 c89c1d c8b373 c8d719 c8f9f9 c8fb26 cc03d9 cc0dec cc167e cc36cf cc46d6 cc5a53 "
        "cc6a33 cc6e2a cc70ed cc79d7 cc7f75 cc7f76 cc8e71 cc9070 cc9891 cc9c3e ccb6c8 ccd342 "
        "ccd539 ccd8c1 ccdb93 cced4d ccef48 d009c8 d02c39 d0574c d072dc d08543 d0a5a6 d0c282 "
        "d0c789 d0d0fd d0dc2c d0e042 d0ec35 d42b6f d42c44 d46624 d46a35 d46d50 d47798 d4789b "
        "d47f35 d48cb5 d4a02a d4ad71 d4adbd d4c93c d4d748 d4e880 d4eb68 d824bd d853ad d862ca "
        "d867d9 d8b190 dc0539 dc0b09 dc3979 dc5d89 dc774c dc7b94 dc8c37 dca5f4 dcab39 dcbbfa "
        "dccec1 dcd83b dcead8 dceb94 dcf719 e00eda e02a66 e02f6d e038b0 e0553d e05fb9 e069ba "
        "e0899d e08c3c e0acf1 e0cbbc e0d173 e0d3b4 e0d491 e4135c e41f7b e4379f e4387e e43a85 "
        "e448c7 e44e2d e455a8 e462c4 e489ca e4a41c e4aa5d e4c722 e4d3f1 e80462 e80ab9 e84040 "
        "e85c0a e86549 e879a3 e8b748 e8ba70 e8bce4 e8d322 e8dc6c e8eb34 e8edf3 ec01d5 ec192e "
        "ec1d8b ec3091 ec4476 eca1cc eca78d ecbb78 ecbd1d ecc018 ecc882 ecce13 ecdd24 ece1a9 "
        "ecf40c f003bc f01d2d f02572 f02929 f04a02 f07816 f07f06 f09e63 f0b2e5 f0b8f7 f0d805 "
        "f0f755 f40f1b f41fc2 f43392 f44b2a f44e05 f45bb4 f45fd4 f47470 f47f35 f48974 f4acc1 "
        "f4b821 f4bd9e f4cfe2 f4dbe6 f4ea67 f4ee31 f80bcb f80f6f f814dd f83918 f84f57 f866f2 "
        "f868ff f86bd9 f872ea f87a41 f87b20 f89e28 f8a5c5 f8a73a f8b7e2 f8c288 f8c650 f8e57e "
        "f8e94f fc2120 fc589a fc5b39 fc7288 fc942e fc9947 fcfbfb "
    ),
    "海康威视": (
        "00bc99 040312 04eecd 083bc1 085411 08a189 08cc81 0c75d2 1012fb 1868cb 188025 240f9b "
        "2428fd 2432ae 244845 24b105 2857be 2ca59c 340962 3c1bf8 40acbf 40b570 4419b6 4447cc "
        "44a642 48785b 4c1f86 4c62df 4cbd8f 4cf5dc 50e538 548c81 54c415 5803fb 5850ed 5c345b "
        "64db8b 686dbc 743fc2 80489f 807c62 80beaf 80f5ae 849459 849a40 88de39 8c22d2 8ce748 "
        "94e1ac 988b0a 989de5 98df82 98f112 a0ff0c a41437 a42902 a44bd9 a4a459 a4d5c2 acb92f "
        "accb51 b0ff0d b4717e b4a382 bc2978 bc5e33 bc9b5e bcad28 bcbac2 c0517e c056e3 c06ded "
        "c42f90 c8a702 cc13f3 d4e853 dc07f8 dcd26a e0baad e0ca3c e0df13 e4d58b e8a0ed eca971 "
        "ecc89c f84dfc fc9ffd "
    ),
    "大华": (
        "08eded 14a78b 202c05 24526a 30ddaa 38af29 3ce36b 3cef8c 401233 407aa4 4c11bf 4c99e8 "
        "5cf51a 64fd29 6c1c71 74c929 8ce9b4 9002a9 98f9cc 9c1463 a0bd1d a8ca87 b44c3b bc325f "
        "c0395a c4aac4 d4430e e02efe e0508b e4246c f4b1c2 f8ce07 fc5f49 fcb69d "
    ),
    "海信": (
        "001a95 08674e 08ba5f 08d0b7 10394e 142e43 18300c 188947 1c6932 1c7b23 20beb4 240e1f "
        "24e271 2cfee2 340aff 38f554 40cd7a 4ca637 587e61 5c3400 64aef1 74d082 88b863 8c9f3b "
        "903c1d 90cf7d a0004c a062fb a88200 a8a648 ac4afe b84dee bc6010 c40826 c42c4f c48ace "
        "c80a35 c816bd cc1228 dc9a7d e43bc9 e48a93 ece660 fc5703 "
    ),
    "TCL": (
        "0000dd 000e1f 001c50 08c3b3 18acc2 2ce032 345180 382656 3c591e 408bf6 4887b8 4a688d "
        "4c14a3 4c4929 5c36b8 5cad76 6c5ab5 800ea9 8c0f7e 987a9b c07982 c87ea1 cc312a cca12b "
        "d065b3 d40511 d814df "
    ),
    "创维": (
        "00167a 001a9a 04ab08 04ce09 084f66 08ff24 0c2c7c 0ca94a 0cf07b 1055e4 109f47 14115d "
        "141346 18aa1e 18ebd4 1c880c 20898a 208b37 249ac8 24e8e5 28c01b 2c1875 2ccce6 3007a3 "
        "303180 3050fd 309176 30f947 348511 34aa31 34d856 38faca 3c55db 3ca00e 40679b 4485da "
        "48555e 4cea27 509fb9 54c27d 5cc6d0 60b705 64b2e4 681aa4 6c1041 6c2cdc 6cc242 703a8c "
        "708540 74ff4c 78530d 785f36 7c4e09 80ee25 8487ff 88cc45 90b67a 947fd8 989449 9c1fe6 "
        "9cf8b8 a04c0c a089e4 ac8866 acfbc2 b09738 b88eb0 bc9d4e c068cc c08f20 c8138b c88f26 "
        "d013c1 d0458d d0b1ca d44d9f e028b1 e4fd9d e822b8 e8a888 f09008 f40a2e f44c70 f4d454 "
        "f847e3 f8b8b4 fc386a fc7a58 "
    ),
    "VMware": (
        "000569 000c29 001c14 005056 "
    ),
    "卓翼": (
        "10e840 4c8125 70b035 80c548 901dff b0d59d c8d5fe "
    ),
    "乐视": (
        "847303 "
    ),
    "百度": (
        "10a4b9 48f3f3 882d53 b85cee cce0da d46075 "
    ),
    "萤石": (
        "0853b1 0ca64c 20bbbc 34c6dd 38f25d 54d60d 588fcf 64244d 64f2fb 78a6a0 78c1ae 94ec13 "
        "ac1c26 ec97e0 f47018 fc2422 "
    ),
    "极米": (
        "800b51 "
    ),
    "绿联": (
        "6c1ff7 ec1ac3 "
    ),
    "涂鸦": (
        "00337a 105a17 10d561 1869d8 18de50 1c90ff 20f1b2 2c1dbb 2cb471 30487d 381f8d 382ce5 "
        "38a5c9 3c0b59 4ca919 508a06 508bb9 68572d 708976 7cf666 80647c 84e342 a09208 a88055 "
        "a8ab18 a8ddbc acf878 b8060d bc351e c0f853 c482e1 cc8cbf d032e7 d082e8 d082eb d4a651 "
        "d81f12 d8c80c d8d668 d8fc92 e4aee4 f8172d fc3cd7 fc671f "
    ),
    "绿米": (
        "18c23c 54ef44 "
    ),
    "石头": (
        "249e7d b04a39 c8c992 "
    ),
    "追觅": (
        "00aef7 70c932 "
    ),
    "小蚁": (
        "5870c6 "
    ),
    "360": (
        "64e172 d0fa1d dc84e9 "
    ),
    "小度": (
        "1c3b01 d484d0 f421ae "
    ),
    "天猫": (
        "109e3a 18146c 18bc5a 242cfe 28fa7a 38d2ca 3c5d29 486e70 503deb 64f0ad 78da07 7c35f8 "
        "8444af b4a678 b89165 d44bb6 d82fe6 f8a763 fc4265 "
    ),
    "大疆": (
        "04a85a 0c9ae6 201f55 249123 3491f0 34d262 481cb9 4c43f6 58b858 60601f 882985 8c5823 "
        "9c5a8a ac611e c8a162 e47a2c ec72f7 f84068 "
    ),
    "华勤": (
        "0455b2 4491db 58d533 6016f3 648fdb 74d713 902181 b0a3f2 c4600a d86c02 f8ba98 "
    ),
    "闻泰": (
        "001ead 14169e 2c5731 541473 84d608 9c8566 a444d1 a4d795 b02a1f c45781 ec354d "
    ),
    "龙旗": (
        "0023b1 0c2576 30d959 542f04 8c7716 b8de5e fc3d93 "
    ),
    "天珑": (
        "00738d 0cec84 18d61c 2c002a 44d3ad 68ee88 7c6cf0 806ab0 a04c5b a0f895 ac2477 b0a2e7 "
        "b43939 b4c0f5 bc4101 bc4434 bcd1d3 c0c976 d0b33f d83c69 e06c4e "
    ),
    "烽火": (
        "000ac2 002fd9 006762 00be9e 0422e7 04a2f3 04c1b9 04ecbb 0830ce 0846c7 087458 0c2a86 "
        "0c35fe 0c6abc 0c7474 0c8447 10071d 104c43 105887 1077b0 1088ce 10dc4a 14172a 142233 "
        "142d79 14e9b2 14f893 185282 18a3e8 18d225 1c398a 1c60d2 1cd1ba 1cde57 2025d2 205d0d "
        "20896f 24b7da 24cacb 24e3a4 24e4c8 28172e 28563a 286dda 28bf89 28f7d6 3085eb 3086f1 "
        "30a176 341a35 342da3 344b3d 34bf90 38144e 383d5b 38637f 387a3c 38a89b 3c1060 3cfb5c "
        "444b7e 48555f 485aea 48a0f8 48f97c 50c6ad 540a77 543e64 54df24 54e005 58239b 583bd9 "
        "58aef1 58c57e 5c7df3 5ca4a4 5ce3b6 60b617 6412aa 649cf3 64b2b4 68403c 685811 6878a8 "
        "689a21 68b76b 68dece 68e5d9 68e905 68feda 6c09bf 6c3845 6c48a6 6c9e7c 6ca4d1 6ca858 "
        "6cd719 70b921 70d51e 7412bb 741e93 7430af 745d68 74c9a3 74cc39 74e19a 74ec42 78465f "
        "7cc74a 7cc77e 7cf9a0 7cfcfd 803af4 809fab 80c7c5 8406fa 844dbe 848102 882067 88238c "
        "88659f 88947e 88b2ab 8c5fad 8c73a0 903cda 903e7f 9055de 9070d3 90837e 9447ee 94aa0a "
        "94d505 98edca 9c6865 9c88ad 9ca6d8 9cfea1 a013cb a0d83d a0e06d a41908 a844aa a8cee7 "
        "a8e705 a8ea71 a8fece ac4e65 ac80ae acc25d acc4a9 accb36 b0104b b05c16 b0a7d2 b0e2e5 "
        "b4608c b49f4d b8c716 b8dfd4 b8f774 bc0004 bc4632 bc8d2d bc9889 bcaa82 bcc00f c03656 "
        "c096a4 c0e8ea c464b7 c4f0ec c84029 c8741b c8e07a c8f6c8 cc0677 cc500a cc77c9 ccb071 "
        "d00492 d041c9 d05995 d069ff d07880 d092fa d40068 d45800 d467e7 d49f29 d4ad2d d4f786 "
        "d4fc13 d89ed4 d8f507 dc47c8 e00ece e02ae6 e0604a e096e8 e0f678 e42f26 e8018d e85ad1 "
        "e8910f e8b3ef e8c417 e8d099 ec8ac7 ece6a2 f0407b f08cfb f0abf3 f4573e f46fed f84d33 "
        "f8716a f8afdb f8c96c f8e4a4 fc61e9 fca6cd fcf647 "
    ),
    "九联": (
        "089c74 184f43 208d04 20b404 20b83d 3c49ff 3c5765 4c7b35 4cd2fb 841a24 84be80 8c1ecf "
        "a0fdd9 e8122d f02178 fca23a "
    ),
    "天邑": (
        "0023c9 004ce5 00e5e4 0443fd 046b25 08010f 1012b4 1469a2 185207 187532 18aaca 1c0ed3 "
        "1cff59 2406f2 241af7 241d48 248be0 28937d 2c4b14 2c6373 305a99 30bdfe 348d52 3868be "
        "389201 4070a5 40f420 4456e2 44ba46 44d506 485ded 48a73c 5408d3 54e061 58d237 5c4a1f "
        "5ca176 5cfc6e 643ab1 645234 645d92 64a40e 64c01a 681a7c 681ea3 68262a 68520e 70378e "
        "74694a 7847e3 787104 78b84b 7ccc1f 7cdac3 8048a5 84b630 8800c6 88010c 8c8172 8cbe6f "
        "9052bf 908674 981e89 988cb3 9c32a9 9c6121 9c9c40 a42a71 a4a528 ac017a ac50ee ace77b "
        "b03f70 b0aad2 b0f3d3 b4cfe0 b8224f b8a792 b8dde8 bc5da3 c01b23 c09120 c0cc42 c4a151 "
        "c814b4 c86c20 cc2614 cc6d55 cca260 d05bcb d44165 d4eede d8ee42 e04fbd e0c63c e0f318 "
        "e82fc6 e86e3e ecf8eb f0016e f092b4 f4323d f86691 f8cdc8 f8e35f fc372b fc9189 "
    ),
    "长虹": (
        "001449 006cfd 00e400 1899f5 24d904 6488ff 783351 842c80 982f3c a0c016 acace2 b46077 "
        "b49e80 c0132b d84710 e8c6e6 "
    ),
    "康佳": (
        "001a34 88795b 8cc5e1 f845ad "
    ),
    "海尔": (
        "0007a8 00258d 04e229 04fa83 145790 18a7f1 24e8ce 2c37c5 3429ef 3c1640 4448ff 540853 "
        "5c241f 60b02b 68e478 94224c a08222 ac8226 acb722 b0a37e bc2b6b bc8ae8 c8d779 d058c0 "
        "d8e23f dc330d dc330e e8eafa f40855 f8828a "
    ),
    "美的": (
        "04d6f4 102c8d 1841c3 242730 2459e5 2ce64d 305223 30b237 345bbb 382187 382fb0 38b9b2 "
        "3c2093 4435d3 502dbb 505e3a 54926a 54b874 607ad8 6ccb7f 7086ce 803e4f 8076c2 847c9b "
        "88f2bd 8c3f44 94368b 9cc12d a0681c a09921 a42a26 a4c892 a8407d ac72dd ac93c4 b07839 "
        "b096ea b490e5 b80bda b88c29 bc0435 bc89f8 c084ff c08840 c43960 d450ee d48457 d8341c "
        "d8d261 e82281 e8f094 f0c9d1 f46639 f800c6 f82a53 f8d554 fcdf00 "
    ),
    "格力": (
        "0447ca 502cc6 580d0d 7cb8e6 9424b8 c03937 "
    ),
    "松下": (
        "000f12 001267 001987 001bd3 0020d9 005040 0080f0 00c08f 00d060 0404b8 04209a 080023 "
        "0c659a 200e0f 20c6eb 20e59b 247823 24a87d 304c7e 34317f 3432e6 34f6d2 3c6fea 4c218c "
        "4c364e 545b86 54cd10 705812 74a57e 74d7ca 80c755 8cc121 949d57 9c611d a81374 b0d888 "
        "b46c47 b8208e bc3e0b bc69cb bcc342 cc5763 cc7ee7 d8aff1 d8b12a e0ee1b ec65cc fa9305 "
    ),
    "飞利浦": (
        "00026c 00054e 0008c6 00095c 0009fb 001788 001ecf 00251b 005009 009020 00903e 00d0de "
        "08006f 1c5a6b 24c42f 24e5aa 7c94b2 e8c1d7 ea9fb1 ecb5fa "
    ),
    "金立": (
        "045604 3478d7 48a380 b898f7 b8b42e dcde4f "
    ),
    "美图": (
        "c09a71 "
    ),
    "锤子": (
        "34d712 b40b44 "
    ),
}


# 运行时展开成 {6 位十六进制前缀: 品牌}
_OUI_BRAND = {}
for _b, _chunks in _OUI_GROUPS.items():
    for _p in _chunks.split():
        _OUI_BRAND[_p] = _b


# 品牌英文名（英文界面下显示 "Xiaomi device" 等）
_BRAND_EN = {
    "一加": "OnePlus", "realme": "realme", "OPPO": "OPPO", "vivo": "vivo",
    "荣耀": "HONOR", "华为": "HUAWEI", "小米": "Xiaomi", "魅族": "MEIZU",
    "努比亚": "nubia", "中兴": "ZTE", "摩托罗拉": "Motorola", "联想": "Lenovo",
    "三星": "Samsung", "Apple": "Apple", "Google": "Google", "索尼": "Sony",
    "诺基亚": "Nokia", "HTC": "HTC", "华硕": "ASUS", "戴尔": "Dell",
    "惠普": "HP", "微软": "Microsoft", "树莓派": "Raspberry Pi", "TP-Link": "TP-Link",
    "水星": "Mercury", "腾达": "Tenda", "H3C": "H3C", "锐捷": "Ruijie",
    "Ubiquiti": "Ubiquiti", "网件": "NETGEAR", "D-Link": "D-Link", "思科": "Cisco",
    "海康威视": "Hikvision", "大华": "Dahua", "海信": "Hisense", "TCL": "TCL",
    "创维": "Skyworth", "VMware": "VMware",
    "卓翼": "Zowee", "乐视": "LeTV", "百度": "Baidu", "萤石": "EZVIZ",
    "极米": "XGIMI", "绿联": "UGREEN", "涂鸦": "Tuya", "绿米": "Aqara",
    "石头": "Roborock", "追觅": "Dreame", "小蚁": "Xiaoyi", "360": "360",
    "小度": "Xiaodu", "天猫": "Tmall", "大疆": "DJI", "华勤": "Huaqin",
    "闻泰": "Wingtech", "龙旗": "Longcheer", "天珑": "Tinno", "烽火": "FiberHome",
    "九联": "Unionman", "天邑": "Tianyi", "长虹": "Changhong", "康佳": "Konka",
    "海尔": "Haier", "美的": "Midea", "格力": "Gree", "松下": "Panasonic",
    "飞利浦": "Philips", "金立": "Gionee", "美图": "Meitu", "锤子": "Smartisan",
}
_KIND_LABELS = {
    "android": ("Android 手机", "Android phone"),
    "iphone": ("iPhone", "iPhone"),
    "pc": ("电脑", "Computer"),
}


def _brand_label(brand):
    """品牌 -> 展示称呼（小米 -> 小米设备 / Xiaomi device）"""
    b = str(brand or "").strip()
    if not b:
        return ""
    if LANG[0] == "en":
        return "%s device" % _BRAND_EN.get(b, b)
    return b + "设备"


def _kind_label(kind):
    z = _KIND_LABELS.get(str(kind or "").strip())
    if not z:
        return ""
    return z[1] if LANG[0] == "en" else z[0]


def _oui_brand(mac):
    """由 MAC 前缀查整机品牌；手机「随机 MAC」（本地管理位）前缀无意义，返回空"""
    parts = str(mac or "").lower().replace("-", ":").split(":")
    if len(parts) < 3:
        return ""
    try:
        first = int(parts[0], 16)
    except ValueError:
        return ""
    if first & 0x02:
        return ""
    return _OUI_BRAND.get("".join(parts[:3]), "")


def share_device_label(name="", brand="", kind="", ip=""):
    """设备展示名：真名 > 品牌设备（小米设备）> 类型（电脑）> 设备 N"""
    name = str(name or "").strip()
    if name:
        return name
    bl = _brand_label(brand)
    if bl:
        return bl
    kl = _kind_label(kind)
    if kl:
        return kl
    ip = str(ip or "").strip()
    if ip:
        return ("Device " if LANG[0] == "en" else "设备 ") + ip.rsplit(".", 1)[-1]
    return "Specified device" if LANG[0] == "en" else "指定设备"


def _mac_random(mac):
    """是不是手机「随机 MAC」（本地管理位为 1，前缀查不到厂商）"""
    first = str(mac or "").strip().replace("-", ":").split(":")[0]
    try:
        return bool(int(first, 16) & 0x02)
    except ValueError:
        return False


def share_scan_label(dev):
    """扫描下拉列表的一行：「展示名 · IP  [品牌 · 类型 / 随机 MAC]」"""
    dev = dev or {}
    ip = str(dev.get("ip") or "")
    name = str(dev.get("name") or "").strip()
    brand = str(dev.get("brand") or "").strip()
    kind = str(dev.get("kind") or "").strip()
    mac = str(dev.get("mac") or "").strip()
    label = share_device_label(name, brand, kind, ip)
    tags = []
    if brand and name:
        b_show = _BRAND_EN.get(brand, brand) if LANG[0] == "en" else brand
        if b_show.lower() not in label.lower():
            tags.append(b_show)
    kl = _kind_label(kind)
    if kl and kl.lower() not in label.lower():
        tags.append(kl)
    if not name and mac and _mac_random(mac):
        # 没名字也没品牌，且 MAC 是随机的（手机/平板常见）：直接标出来，省得以为是程序没识别
        tags.append("random MAC" if LANG[0] == "en" else "随机 MAC")
    tail = ("  [" + " · ".join(tags) + "]") if tags else ""
    return "%s · %s%s" % (label, ip, tail)


def _tidy_device_name(name, ip=""):
    """清洗主机名 / 标题：丢掉 IP、bogon 之类占位符，去掉 .local 等后缀"""
    s = str(name or "").strip().strip("\"'")
    if not s or _valid_ipv4(s):
        return ""
    s = s.rstrip(".")
    low = s.lower()
    if low in ("bogon", "localhost", "localdomain", "local", "unknown", "null", "none",
               "android", "workgroup"):
        return ""
    if low.startswith("bogon.") or (ip and low == str(ip).lower()):
        return ""
    if low.endswith(".local"):
        s = s[:-6]
    return s.strip()[:40]


def _dns_skip_name(data, off):
    """跳过 DNS 报文里的域名（含压缩指针），返回下一字段偏移"""
    for _ in range(32):
        if off >= len(data):
            return len(data)
        ln = data[off]
        if ln == 0:
            return off + 1
        if (ln & 0xC0) == 0xC0:
            return off + 2
        off += 1 + ln
    return len(data)


def _dns_read_name(data, off):
    """读 DNS 域名（支持压缩指针），返回 (name, next_off)"""
    labels = []
    end = None
    for _ in range(32):
        if off >= len(data):
            break
        ln = data[off]
        if ln == 0:
            if end is None:
                end = off + 1
            break
        if (ln & 0xC0) == 0xC0:
            if off + 1 >= len(data):
                if end is None:
                    end = off + 2
                break
            if end is None:
                end = off + 2
            off = ((ln & 0x3F) << 8) | data[off + 1]
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("latin1", "ignore"))
        off += 1 + ln
    return ".".join(labels), (end if end is not None else off)


def _parse_mdns_ptr(data, ip=""):
    """从一条 mDNS 响应报文里取第一个 PTR 名字（解析失败返回空串）"""
    try:
        if len(data) < 12:
            return ""
        _tid, _fl, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
        off = 12
        for _ in range(qd):
            _n, off = _dns_read_name(data, off)
            off += 4
        for _ in range(an + ns + ar):
            _n, off = _dns_read_name(data, off)
            if off + 10 > len(data):
                break
            typ, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if typ == 12 and rdlen > 0:
                target, _ = _dns_read_name(data, off)
                nm = _tidy_device_name(target, ip)
                if nm and "in-addr.arpa" not in nm.lower():
                    return nm
            off += rdlen
    except Exception:
        return ""
    return ""


def _mdns_reverse_name(ip, timeout=0.6):
    """mDNS 反向 PTR 查询：部分设备（智能家居、iPhone 等）会回答「xxx.local」"""
    if not _valid_ipv4(ip):
        return ""
    qname = ".".join(reversed(str(ip).split("."))) + ".in-addr.arpa"
    enc = b"".join(bytes([len(x)]) + x.encode("ascii", "ignore")
                   for x in qname.split(".")) + b"\x00"
    pkt = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + enc + struct.pack("!HH", 12, 0x8001)
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.sendto(pkt, ("224.0.0.251", 5353))
        deadline = time.time() + float(timeout)
        while time.time() < deadline:
            try:
                data, _addr = sock.recvfrom(2048)
            except socket.timeout:
                break
            except OSError:
                break
            nm = _parse_mdns_ptr(data, ip)
            if nm:
                return nm
    except Exception:
        return ""
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass
    return ""


def _parse_nbstat_names(data):
    """解析 NetBIOS 节点状态响应，返回其中的唯一名列表（去重）"""
    names = []
    try:
        if len(data) < 12:
            return names
        _tid, _fl, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
        off = 12
        for _ in range(qd):
            off = _dns_skip_name(data, off) + 4
        for _ in range(an + ns + ar):
            off = _dns_skip_name(data, off)
            if off + 10 > len(data):
                break
            typ, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rd = data[off:off + rdlen]
            off += rdlen
            if typ != 0x0021 or len(rd) < 1:
                continue
            total = min(int(rd[0]), (len(rd) - 1) // 18)
            for i in range(total):
                ent = rd[1 + i * 18:1 + (i + 1) * 18]
                nm = ent[:15].split(b"\x00", 1)[0].decode("latin1", "ignore").strip()
                suffix = ent[15]
                flags = struct.unpack("!H", ent[16:18])[0]
                if suffix == 0x00 and not (flags & 0x8000) and nm and nm not in names:
                    names.append(nm)
    except Exception:
        return names
    return names


def _netbios_name(ip, timeout=0.6):
    """NetBIOS 节点状态查询（UDP 137）：拿 Windows / NAS 的计算机名"""
    if not _valid_ipv4(ip):
        return ""
    tid = ((int(time.time() * 1000) ^ os.getpid()) & 0x7FFF) or 1
    pkt = (struct.pack("!HHHHHH", tid, 0, 1, 0, 0, 0)
           + b"\x20" + b"CK" + b"AA" * 15 + b"\x00"
           + struct.pack("!HH", 0x0021, 0x0001))
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(pkt, (ip, 137))
        data, _addr = sock.recvfrom(2048)
    except Exception:
        return ""
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass
    for nm in _parse_nbstat_names(data):
        clean = _tidy_device_name(nm, ip)
        if clean:
            return clean
    return ""


_HTTP_TITLE_BAD = (
    "403 forbidden", "404 not found", "400 bad request", "401 unauthorized",
    "500 internal server error", "502 bad gateway", "503 service unavailable",
    "welcome to nginx", "it works", "index of /", "login", "sign in", "登录",
    "后台管理", "管理登录", "路由器",
)


def _http_probe_title(ip, ports=None, timeout=0.9):
    """抓设备 80/8080 管理页的 <title>（如「海纳思系统」），只读 GET /"""
    ports = list(ports or ())
    port = next((p for p in (80, 8080, 8000) if p in ports), 0)
    if not port:
        return ""
    sock = None
    buf = b""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        sock.settimeout(timeout)
        req = ("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n"
               "Accept: text/html\r\nConnection: close\r\n\r\n" % ip)
        sock.sendall(req.encode("ascii"))
        deadline = time.time() + max(timeout, 0.5)
        while len(buf) < 16384 and time.time() < deadline:
            try:
                part = sock.recv(4096)
            except socket.timeout:
                break
            if not part:
                break
            buf += part
            if b"</title>" in buf.lower():
                break
    except Exception:
        return ""
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass
    if not buf:
        return ""
    text = buf.decode("utf-8", "replace")
    if "\ufffd" in text[:4000]:
        text = buf.decode("gb18030", "replace")
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
    if not m:
        return ""
    title = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()
    for suf in (" - 登录", "- 登录", " - Login", "- Login", " | 登录", " 登录",
                " - Sign in", " - 管理员登录", " - 管理后台"):
        if title.endswith(suf):
            title = title[:-len(suf)].strip()
    low = title.lower()
    if not title or len(title) > 40:
        return ""
    if re.match(r"^(400|401|403|404|500|502|503)\b", low):
        return ""
    for bad in _HTTP_TITLE_BAD:
        if low == bad:
            return ""
    return _tidy_device_name(title, ip)


def _adb_device_name(ip, ports=None, timeout=12):
    """5555 端口开着的 Android 设备：用 adb 读「设置里的设备名」/ 厂商型号"""
    if 5555 not in list(ports or ()):
        return ""
    if not adb_path():
        return ""
    addr = "%s:5555" % ip
    try:
        states = adb_connected_devices()
    except Exception:
        states = {}
    state = states.get(addr)
    if state is None:
        _code, out = _adb_run(["connect", addr], timeout=3)
        if re.search(r"(?i)(failed to connect|cannot connect|unable to connect)", out):
            return ""
        if not re.search(r"(?i)connected to", out):
            return ""
        try:
            states = adb_connected_devices()
        except Exception:
            states = {}
        state = states.get(addr)
    if state != "device":
        return ""
    vals = {}
    for key, args in (("devname", ["shell", "settings", "get", "global", "device_name"]),
                      ("market", ["shell", "getprop", "ro.product.marketname"]),
                      ("model", ["shell", "getprop", "ro.product.model"]),
                      ("brand", ["shell", "getprop", "ro.product.brand"]),
                      ("maker", ["shell", "getprop", "ro.product.manufacturer"])):
        code, out = _adb_run(["-s", addr] + args, timeout=3)
        if code != 0 or not out:
            continue
        line = out.splitlines()[0].strip().strip("\"'")
        if line and line.lower() not in ("null", "unknown") and len(line) <= 40:
            vals[key] = line
    name = vals.get("devname") or vals.get("market") or ""
    if not name:
        brand = vals.get("brand") or vals.get("maker") or ""
        model = vals.get("model") or ""
        if brand and model and not model.lower().startswith(brand.lower()):
            name = "%s %s" % (brand, model)
        else:
            name = model or brand
    return _tidy_device_name(name, ip)


def _ua_name_specific(name):
    """UA 里识别出的名字够不够具体（"Windows 电脑"、"Android 10" 这类太泛）"""
    name = str(name or "").strip()
    if not name:
        return False
    if name in ("Windows 电脑", "Mac", "Linux 电脑", "iPhone", "iPad", "鸿蒙设备",
                "HarmonyOS device", "安卓手机", "Android phone"):
        return False
    if re.fullmatch(r"Android\s+[0-9.]+", name):
        return False
    return True


def identify_lan_device(ip, mac="", ports=None, kind="", ua_name=None):
    """综合多种来源识别设备名，返回 {"name", "brand", "src"}（src 为名字来源）"""
    ports = list(ports or ())
    if ua_name is None:
        try:
            ua_name = share_seen().get(ip, "")
            if not ua_name and mac:
                sm = share_cfg().get("seen_mac")
                if isinstance(sm, dict):
                    ua_name = sm.get(str(mac).strip().lower(), "")
        except Exception:
            ua_name = ""
    ua_name = str(ua_name or "").strip()[:40]
    name, src = "", ""
    if 5555 in ports:
        nm = _adb_device_name(ip, ports)
        if nm:
            name, src = nm, "adb"
    if not name:
        h = _resolve_net_name(ip)
        if h:
            name, src = h, "dns"
    if not name and _ua_name_specific(ua_name):
        name, src = ua_name, "ua"
    if not name:
        h = _http_probe_title(ip, ports)
        if h:
            name, src = h, "http"
    if not name:
        h = _mdns_reverse_name(ip)
        if h:
            name, src = h, "mdns"
    if not name and (kind == "pc" or 445 in ports or 139 in ports):
        h = _netbios_name(ip)
        if h:
            name, src = h, "netbios"
    if not name and ua_name:
        name, src = ua_name, "ua"
    return {"name": name[:40], "brand": _oui_brand(mac), "src": src}


# ---------- 局域网设备发现（扫描在线设备：IP / 主机名 / MAC / 类型） ----------
def _parse_arp_table(text):
    """从 arp -a / ip neigh 输出里提取 {ip: mac}（两种格式的 IP 与 MAC 之间都可能是别的字段）"""
    out = {}
    for line in str(text or "").splitlines():
        m_ip = re.search(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", line)
        m_mac = re.search(r"(?<![0-9a-fA-F])([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})(?![0-9a-fA-F])",
                          line)
        if not m_ip or not m_mac:
            continue
        ip = m_ip.group(1)
        mac = m_mac.group(1).replace("-", ":").lower()
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            continue
        if _valid_ipv4(ip) and not ip.startswith(("224.", "239.", "255.")):
            out[ip] = mac
    return out


def _arp_table():
    try:
        if IS_WIN:
            r = subprocess.run(["arp", "-a"], capture_output=True, timeout=5,
                               creationflags=CREATE_NO_WINDOW)
            text = (r.stdout or b"").decode("gbk", "ignore")
        else:
            r = subprocess.run(["ip", "neigh"], capture_output=True, timeout=5)
            text = (r.stdout or b"").decode("utf-8", "ignore")
        return _parse_arp_table(text)
    except Exception:
        return {}


def _ping_host(ip, timeout_ms=350):
    try:
        if IS_WIN:
            cmd = ["ping", "-n", "1", "-w", str(int(timeout_ms)), ip]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", ip]
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           creationflags=CREATE_NO_WINDOW if IS_WIN else 0, timeout=2.5)
        return r.returncode == 0
    except Exception:
        return False


def _tcp_probe(ip, ports=(5555, 62078, 80, 443, 445), timeout=0.2):
    opened = []
    for port in ports:
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((ip, int(port))) == 0:
                opened.append(int(port))
        except Exception:
            pass
        finally:
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass
    return opened


def _resolve_net_name(ip, timeout=1.0):
    """反查主机名（限时，拿不到就返回空串，不拖慢扫描）"""
    box = []

    def work():
        try:
            h = socket.gethostbyaddr(ip)[0]
            h = _tidy_device_name(h, ip)
            low = h.lower()
            if (h and low not in ("bogon", "localhost", "localdomain", "local")
                    and not low.startswith("bogon.") and not _valid_ipv4(h)
                    and low != str(ip).lower()):
                box.append(h)
        except Exception:
            pass

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    return box[0] if box else ""


def _lan_scan_targets():
    """本机所在 /24 网段里除本机外的地址"""
    ips = lan_ipv4s()
    if not ips:
        return []
    base = ".".join(ips[0].split(".")[:3])
    me = set(ips)
    return ["%s.%d" % (base, n) for n in range(1, 255)
            if ("%s.%d" % (base, n)) not in me]


def discover_lan_devices(progress=None, timeout_ms=350):
    """扫描局域网里的在线设备，返回按 IP 排序的列表：
    [{"ip", "name", "brand", "mac", "kind", "ports", "src"}]，kind 取 android / iphone / pc / ""；
    name 来自 ADB / 反向 DNS / 访问过的 UA / mDNS / HTTP 标题 / NetBIOS 等，brand 来自 MAC 厂商前缀"""
    targets = _lan_scan_targets()
    if not targets:
        return []
    target_set = set(targets)
    online = set()
    total = len(targets)
    done = [0]
    lock = threading.Lock()

    def ping_one(ip):
        ok = _ping_host(ip, timeout_ms)
        with lock:
            done[0] += 1
            if progress and (done[0] % 24 == 0 or done[0] == total):
                try:
                    progress(done[0], total)
                except Exception:
                    pass
        return ok

    try:
        with ThreadPoolExecutor(max_workers=64) as ex:
            for ip, ok in zip(targets, ex.map(ping_one, targets)):
                if ok:
                    online.add(ip)
    except Exception:
        pass
    # ping 会触发 ARP 请求：能回应 ARP 但禁 ping 的设备也会出现在 arp 表里
    arp = _arp_table()
    for ip in arp:
        if ip in target_set:
            online.add(ip)
    if not online:
        return []

    try:
        seen = share_seen()
        sm = share_cfg().get("seen_mac")
        seen_mac = sm if isinstance(sm, dict) else {}
    except Exception:
        seen, seen_mac = {}, {}

    def detail(ip):
        mac = arp.get(ip, "")
        ports = _tcp_probe(ip)
        kind = ""
        if 5555 in ports:
            kind = "android"
        elif 62078 in ports:
            kind = "iphone"
        elif any(p in ports for p in (445, 139)):
            kind = "pc"
        ua_name = seen.get(ip, "") or (seen_mac.get(str(mac).lower(), "") if mac else "")
        ident = identify_lan_device(ip, mac, ports, kind, ua_name=ua_name)
        return {"ip": ip, "name": ident["name"], "brand": ident["brand"],
                "mac": mac, "kind": kind, "ports": ports,
                "src": ident["src"]}

    items = sorted(online, key=lambda s: tuple(int(x) for x in s.split(".")))
    try:
        with ThreadPoolExecutor(max_workers=min(16, len(items))) as ex:
            return list(ex.map(detail, items))
    except Exception:
        return [detail(ip) for ip in items]


# ---------- ADB：把 APK 直接推送到锁定的 Android 设备安装 ----------
def adb_path():
    """定位 adb 可执行文件（PATH / ANDROID_HOME / Android Studio 默认 SDK 目录）"""
    exe = "adb.exe" if IS_WIN else "adb"
    cands = [shutil.which("adb"), shutil.which("adb.exe")]
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        base = os.environ.get(env)
        if base:
            cands.append(str(Path(base) / "platform-tools" / exe))
    la = os.environ.get("LOCALAPPDATA")
    if la:
        cands.append(str(Path(la) / "Android" / "Sdk" / "platform-tools" / exe))
    for c in cands:
        try:
            if c and Path(c).exists():
                return str(c)
        except Exception:
            pass
    return ""


def _adb_run(args, timeout=30):
    exe = adb_path()
    if not exe:
        return -1, "未找到 adb（请安装 Android platform-tools 并加入 PATH）"
    try:
        r = subprocess.run([exe] + [str(a) for a in args], capture_output=True,
                           timeout=timeout,
                           creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        raw = (r.stdout or b"") + b"\n" + (r.stderr or b"")
        out = raw.decode("utf-8", "replace")
        out = "\n".join(ln.strip() for ln in out.splitlines() if ln.strip())
        return r.returncode, out
    except subprocess.TimeoutExpired:
        return -2, "adb 执行超时（%ss）" % timeout
    except Exception as e:
        return -3, str(e)


def adb_connected_devices():
    """返回 {"ip:端口" 或 mDNS 实例名: 状态}（device / offline / unauthorized / authorizing）"""
    code, out = _adb_run(["devices"], timeout=8)
    res = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] in ("device", "offline", "unauthorized", "authorizing"):
            if ":" in parts[0] or parts[0].lower().endswith("._adb-tls-connect._tcp"):
                res[parts[0]] = parts[1]
    return res


# Android 11+ 无线调试的服务类型（端口每次开关都会变，靠 mDNS 广播自动找）
_ADB_MDNS_TYPES = (
    ("connect", "_adb-tls-connect._tcp.local"),
    ("connect", "_adb._tcp.local"),            # Android 10 及更早的 ADB over network
    ("pair", "_adb-tls-pairing._tcp.local"),   # 「使用配对码配对设备」弹窗打开时广播
)


def _parse_mdns_records(data):
    """解析一条 mDNS 报文里的全部资源记录 → [{"name","type","target","port","ip","text"}]"""
    out = []
    try:
        if len(data) < 12:
            return out
        _tid, _fl, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
        off = 12
        for _ in range(qd):
            _n, off = _dns_read_name(data, off)
            off += 4
        for _ in range(an + ns + ar):
            name, off = _dns_read_name(data, off)
            if off + 10 > len(data):
                break
            typ, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if off + rdlen > len(data):
                break
            rec = {"name": name, "type": typ, "target": "", "port": 0, "ip": "", "text": ""}
            if typ == 12:                       # PTR：服务类型 → 实例名
                rec["target"], _ = _dns_read_name(data, off)
            elif typ == 33 and rdlen >= 6:      # SRV：实例名 → 主机 + 端口
                rec["port"] = struct.unpack("!H", data[off + 4:off + 6])[0]
                rec["target"], _ = _dns_read_name(data, off + 6)
            elif typ == 1 and rdlen == 4:       # A：主机 → IPv4
                rec["ip"] = socket.inet_ntoa(data[off:off + 4])
            elif typ == 16:                     # TXT
                rec["text"] = data[off:off + rdlen].decode("utf-8", "replace")
            out.append(rec)
            off += rdlen
    except Exception:
        return out
    return out


def _collect_adb_services(records):
    """records: [(报文, 发送方 IP)] → {"connect": {ip: 端口}, "pair": {ip: 端口}, "names": {ip: 实例名}}"""
    res = {"connect": {}, "pair": {}, "names": {}}
    svc_map = {name.lower(): kind for kind, name in _ADB_MDNS_TYPES}
    srv, arec, ptrs = {}, {}, []
    for data, sender in records:
        for rec in _parse_mdns_records(data):
            typ = rec["type"]
            if typ == 12:
                kind = svc_map.get(rec["name"].lower().rstrip("."))
                if kind and rec["target"]:
                    ptrs.append((kind, rec["target"], sender))
            elif typ == 33 and rec["port"]:
                srv[rec["name"].lower().rstrip(".")] = (
                    rec["target"].lower().rstrip("."), rec["port"], sender)
            elif typ == 1 and rec["ip"]:
                arec[rec["name"].lower().rstrip(".")] = rec["ip"]
    for kind, inst, sender in ptrs:
        key = inst.lower().rstrip(".")
        if key not in srv:
            continue
        target, port, sip = srv[key]
        ip = arec.get(target) or sip or sender
        if not _valid_ipv4(ip) or ip.startswith(("127.", "0.")):
            continue
        res[kind].setdefault(ip, port)
        if inst:
            res["names"].setdefault(ip, inst.split("._")[0])
    return res


def _mdns_adb_services(timeout=1.5):
    """mDNS 组播查询 Android 无线调试端口（配对 / 连接），返回同 _collect_adb_services"""
    records = []
    sock = None
    try:
        pkt = struct.pack("!HHHHHH", 0, 0, len(_ADB_MDNS_TYPES), 0, 0, 0)
        for _kind, name in _ADB_MDNS_TYPES:
            enc = b"".join(bytes([len(x)]) + x.encode("ascii", "ignore")
                           for x in name.split(".")) + b"\x00"
            pkt += enc + struct.pack("!HH", 12, 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        except Exception:
            pass
        for _ in range(2):
            try:
                sock.sendto(pkt, ("224.0.0.251", 5353))
            except Exception:
                pass
        deadline = time.time() + max(0.2, float(timeout))
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            records.append((data, addr[0]))
    except Exception:
        pass
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass
    return _collect_adb_services(records)


def _adb_mdns_services(timeout=5):
    """用 adb 自带的 mDNS 发现再查一遍（`adb mdns services`），解析结果同 _collect_adb_services"""
    res = {"connect": {}, "pair": {}, "names": {}}
    code, out = _adb_run(["mdns", "services"], timeout=timeout)
    if code != 0 or not out:
        return res
    for line in out.splitlines():
        low = line.lower()
        if "_adb-tls-pairing._tcp" in low:
            kind = "pair"
        elif "_adb-tls-connect._tcp" in low or "_adb._tcp" in low:
            kind = "connect"
        else:
            continue
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})", line)
        if not m or not _valid_ipv4(m.group(1)):
            continue
        ip, port = m.group(1), int(m.group(2))
        if 0 < port <= 65535:
            res[kind].setdefault(ip, port)
            res["names"].setdefault(ip, line.split()[0])
    return res


def _adb_discover_ports(ip, timeout=1.5, use_adb=True):
    """自动找手机当前的无线调试端口 → {"connect": [端口...], "pair": [端口...]}"""
    ip = str(ip or "").strip()
    out = {"connect": [], "pair": [], "names": []}
    if not _valid_ipv4(ip):
        return out
    sources = [_mdns_adb_services(timeout=timeout)]
    if use_adb and adb_path():
        sources.append(_adb_mdns_services())
    for src in sources:
        for kind in ("connect", "pair"):
            p = src.get(kind, {}).get(ip)
            if p and p not in out[kind]:
                out[kind].append(p)
        nm = src.get("names", {}).get(ip)
        if nm and nm not in out["names"]:
            out["names"].append(nm)
    return out


def _adb_match_device(devs, ip, names=()):
    """从 adb devices 结果里找属于这台设备的地址 → (addr, state)；优先已授权连接"""
    ip = str(ip or "").strip()
    names = [str(n) for n in (names or ()) if n]
    for addr, st in devs.items():
        if addr.startswith(ip + ":") and st == "device":
            return addr, st
    for addr, st in devs.items():
        if st == "device" and any(addr.lower().startswith(n.lower() + ".")
                                  for n in names):
            return addr, st
    for addr, st in devs.items():
        if addr.startswith(ip + ":") or any(addr.lower().startswith(n.lower() + ".")
                                            for n in names):
            return addr, st
    return "", ""


def adb_connect_device(ip, port=5555, timeout=12):
    """adb connect 到设备，返回 (是否成功, 输出说明)"""
    ip = str(ip or "").strip()
    try:
        port = int(port)
    except Exception:
        port = 5555
    addr = "%s:%d" % (ip, port)
    code, out = _adb_run(["connect", addr], timeout=timeout)
    low = out.lower()
    ok = ("connected to" in low and "cannot" not in low and "failed" not in low
          and "unable" not in low)
    if ok:
        d = share_device()
        if str(d.get("ip") or "") == ip:
            d["adb_port"] = port
    return ok, out or ("连接 %s 失败" % addr)


def adb_pair_device(ip, pair_port, pair_code, timeout=25):
    """Android 11+ 无线调试配对：adb pair ip:配对端口 配对码"""
    try:
        pair_port = str(int(str(pair_port).strip()))
    except Exception:
        return False, "配对端口无效"
    pair_code = str(pair_code or "").strip()
    if not pair_code:
        return False, "请填写 6 位配对码"
    code, out = _adb_run(["pair", "%s:%s" % (str(ip).strip(), pair_port), pair_code],
                         timeout=timeout)
    ok = "successfully paired" in out.lower()
    return ok, out or ("配对失败（返回码 %s）" % code)


def adb_device_model(addr, timeout=8):
    code, out = _adb_run(["-s", addr, "shell", "getprop", "ro.product.model"], timeout=timeout)
    if code == 0 and out.strip():
        return out.strip().splitlines()[0].strip()
    return ""


def _adb_candidate_ports(port=None):
    """ADB 连接要尝试的端口：调用方指定的 + 上次成功的 + 默认 5555"""
    ports = []
    for cand in (port, share_device().get("adb_port"), 5555):
        try:
            p = int(cand or 0)
        except Exception:
            p = 0
        if p and p not in ports:
            ports.append(p)
    return ports


def _adb_ensure_device(ip, ports, timeout=12, auto=True):
    """确保 ADB 已经连上指定设备：返回 (设备地址, 错误说明)。
    auto=True 时先自动发现手机当前的无线调试端口（mDNS），不用手动填端口。"""
    ip = str(ip or "").strip()
    cand = []
    for p in ports or ():
        try:
            p = int(p)
        except Exception:
            continue
        if p and p not in cand:
            cand.append(p)
    # 已连着（按 IP 就能认出来）→ 直接返回，不浪费时间查 mDNS
    devs = adb_connected_devices()
    addr, st = _adb_match_device(devs, ip)
    if addr and st == "device":
        return addr, ""
    if addr and st == "unauthorized":
        return "", "设备未授权调试：请在手机上点「允许」后重试。"
    disc = _adb_discover_ports(ip, use_adb=bool(adb_path())) if auto else {
        "connect": [], "names": []}
    for p in disc["connect"]:
        if p not in cand:
            cand.insert(0, p)
    names = disc["names"]
    if names:
        addr, st = _adb_match_device(devs, ip, names)
        if addr and st == "device":
            return addr, ""
    for p in cand:
        addr = "%s:%d" % (ip, p)
        ok, _out = adb_connect_device(ip, p, timeout=timeout)
        if ok:
            devs = adb_connected_devices()
            m_addr, m_st = _adb_match_device(devs, ip, names)
            if m_addr and m_st == "device":
                if m_addr != addr and ":" not in m_addr:
                    try:
                        d = share_device()
                        if str(d.get("ip") or "") == ip:
                            d["adb_port"] = p
                    except Exception:
                        pass
                return m_addr, ""
            if (devs.get(addr) == "unauthorized") or (m_st == "unauthorized"):
                return "", "设备未授权调试：请在手机上点「允许」后重试。"
    return "", (
        "无法通过 ADB 连接设备 %s。\n\n"
        "· 手机需开启「开发者选项 → 无线调试」，并和电脑在同一个 Wi‑Fi；\n"
        "· Android 11+ 首次使用要配对一次（6 位配对码，只需一次，之后自动连接）；\n"
        "· 或者直接用手机浏览器打开分享地址，点 APK 右侧的「安装」按钮下载安装。" % ip)


def adb_pair_auto(ip, pair_code, pair_port=None, timeout=25):
    """自动配对：不用填配对端口，自动找手机「使用配对码配对设备」弹窗广播的端口。
    返回 (是否成功, 说明)"""
    pair_code = str(pair_code or "").strip()
    if not pair_code:
        return False, "请填写手机上显示的 6 位配对码"
    ports = []
    if pair_port:
        ports.append(str(pair_port).strip())
    else:
        disc = _adb_discover_ports(ip, use_adb=bool(adb_path()))
        ports = [str(p) for p in disc.get("pair", [])]
        if not ports:
            return False, ("没找到手机的配对端口：请先让手机停留在「无线调试 → 使用配对码配对设备」"
                           "弹窗上（配对端口只在弹窗打开时广播），或点「手动填端口」填配对端口。")
    last = ""
    for pp in ports:
        ok, out = adb_pair_device(ip, pp, pair_code, timeout=timeout)
        if ok:
            return True, out
        last = out
    return False, last or "配对失败：请检查配对码（手机弹窗里的 6 位数字）"


def adb_install_apk(apk_path, ip, port=None, timeout=600):
    """把 APK 安装到指定设备。返回 (是否成功, 说明)"""
    apk = Path(str(apk_path))
    if not apk.is_file():
        return False, "APK 文件不存在：%s" % apk
    if not apk.name.lower().endswith(".apk"):
        return False, "不是 APK 文件：%s" % apk.name
    addr, err = _adb_ensure_device(ip, _adb_candidate_ports(port))
    if not addr:
        return False, err
    code, out = _adb_run(["-s", addr, "install", "-r", "-d", str(apk)], timeout=timeout)
    low = out.lower()
    if "success" in low:
        return True, "已安装到 %s（%s）" % (addr, apk.name)
    if "install_failed_update_incompatible" in low:
        return False, "安装失败：手机上已装版本签名不同，请先卸载旧版再试"
    if "install_failed_version_downgrade" in low:
        return False, "安装失败：手机上的版本更高（未允许降级）"
    if "device unauthorized" in low:
        return False, "安装失败：设备未授权调试，请在手机上点「允许」"
    if "no devices" in low or "not found" in low or "device offline" in low:
        return False, "安装失败：设备连接已断开，请重新连接后再试"
    tail = out.splitlines()[-1] if out else ("adb 返回码 %s" % code)
    return False, "安装失败：%s" % tail


def adb_push_file(local_path, ip, remote_dir="/sdcard/Download/", port=None, timeout=600):
    """把普通文件推送到 Android 设备的 Download 目录（手机文件管理器/下载里直接能看到）。
    返回 (是否成功, 说明)"""
    f = Path(str(local_path))
    if not f.is_file():
        return False, "文件不存在：%s" % f
    addr, err = _adb_ensure_device(ip, _adb_candidate_ports(port))
    if not addr:
        return False, err
    remote = str(remote_dir or "/sdcard/Download/")
    if not remote.endswith("/"):
        remote += "/"
    code, out = _adb_run(["-s", addr, "push", str(f), remote + f.name], timeout=timeout)
    low = out.lower()
    if code == 0 and "error" not in low and "failed" not in low:
        return True, "已发送到 %s 的 %s%s" % (addr.split(":")[0], remote, f.name)
    tail = out.splitlines()[-1] if out else ("adb 返回码 %s" % code)
    return False, "发送失败：%s" % tail


_SHARE_CSS = """
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;padding:0}
body{min-height:100vh;background:#070d18;color:#e9f1ff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;line-height:1.5;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;z-index:-2;background:radial-gradient(900px 520px at 12% -8%,rgba(47,155,255,.28),transparent 60%),radial-gradient(760px 480px at 105% 0%,rgba(55,211,153,.16),transparent 55%),radial-gradient(700px 500px at 50% 115%,rgba(124,92,255,.14),transparent 60%),#070d18}
body::after{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;opacity:.35;background-image:linear-gradient(rgba(255,255,255,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.035) 1px,transparent 1px);background-size:44px 44px;-webkit-mask-image:radial-gradient(ellipse at top,black 20%,transparent 75%);mask-image:radial-gradient(ellipse at top,black 20%,transparent 75%)}
.wrap{max-width:820px;margin:0 auto;padding:26px 18px 56px}
.top{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:20px}
.brand{display:flex;align-items:center;gap:12px;min-width:0}
.logo{width:42px;height:42px;flex:none;border-radius:13px;display:flex;align-items:center;justify-content:center;font-weight:800;letter-spacing:.5px;font-size:15px;color:#fff;background:linear-gradient(135deg,#2f9bff,#1a6fd0 55%,#37d399);box-shadow:0 8px 26px rgba(47,155,255,.35)}
.t1{font-size:14px;font-weight:700;letter-spacing:.3px;color:#eaf2ff;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.t2{font-size:12px;color:#8ea4c4;display:flex;align-items:center;gap:6px}
.dot{width:7px;height:7px;border-radius:50%;background:#37d399;box-shadow:0 0 0 4px rgba(55,211,153,.15);display:inline-block}
.logout{flex:none;font-size:12px;color:#8ea4c4;text-decoration:none;padding:7px 12px;border-radius:999px;border:1px solid rgba(140,170,220,.22);background:rgba(19,28,46,.6)}
.hero{position:relative;overflow:hidden;border-radius:22px;padding:26px 26px 22px;margin-bottom:18px;border:1px solid rgba(120,160,220,.18);background:linear-gradient(160deg,rgba(23,38,64,.92),rgba(14,22,38,.94));box-shadow:0 24px 60px rgba(0,0,0,.35)}
.hero::before{content:"";position:absolute;inset:0 0 auto 0;height:3px;background:linear-gradient(90deg,#2f9bff,#37d399,#2f9bff);opacity:.9}
.eyebrow{font-size:11px;letter-spacing:2.4px;color:#6fb9ff;font-weight:700;margin-bottom:8px}
.hero h1{margin:0 0 8px;font-size:27px;line-height:1.25;font-weight:800;letter-spacing:.2px}
.hero p{margin:0 0 16px;color:#9db1cf;font-size:14px;max-width:580px}
.chips{display:flex;flex-wrap:wrap;gap:8px}
.chip{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:#cfe0f8;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.08);padding:6px 12px;border-radius:999px;white-space:nowrap}
.chip::before{content:"";width:6px;height:6px;border-radius:50%;background:#3fa4ff;box-shadow:0 0 8px rgba(63,164,255,.8)}
.chip.alt::before{background:#37d399;box-shadow:0 0 8px rgba(55,211,153,.8)}
.chip.lockchip{color:#ffe2a8;background:rgba(255,170,60,.12);border-color:rgba(255,170,60,.35)}
.chip.lockchip::before{background:#ffb454;box-shadow:0 0 8px rgba(255,180,84,.85)}
.dropzone{margin-bottom:18px;border-radius:20px;border:1.5px dashed rgba(111,185,255,.45);background:rgba(17,28,48,.62);padding:20px 18px;text-align:center;cursor:pointer;transition:border-color .18s,background .18s,transform .18s}
.dropzone:hover{border-color:#3fa4ff;background:rgba(22,38,66,.78)}
.dropzone.over{border-color:#37d399;background:rgba(23,52,58,.8);transform:scale(1.005)}
.dz-icon{width:44px;height:44px;margin:0 auto 8px;border-radius:14px;display:flex;align-items:center;justify-content:center;font-size:20px;font-weight:800;color:#0b1220;background:linear-gradient(135deg,#5fb7ff,#37d399);box-shadow:0 8px 22px rgba(47,155,255,.3)}
.dz-title{font-size:14px;font-weight:700;color:#eef5ff}
.dz-sub{font-size:12px;color:#8298b8;margin-top:3px}
.tasks{display:flex;flex-direction:column;gap:8px;margin-top:14px;text-align:left}
.tasks:empty{display:none}
.task{background:rgba(8,15,28,.7);border:1px solid rgba(120,160,220,.16);border-radius:12px;padding:9px 12px}
.task-top{display:flex;justify-content:space-between;gap:10px;font-size:12px;color:#dbe8fb}
.task-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.task-state{color:#8ea4c4;flex:none}
.bar{height:5px;border-radius:99px;background:rgba(255,255,255,.08);margin-top:7px;overflow:hidden}
.bar i{display:block;height:100%;width:0;border-radius:99px;background:linear-gradient(90deg,#2f9bff,#37d399);transition:width .15s linear}
.task.ok .bar i{background:#37d399}
.task.err .bar i{background:#ff5f6d}
.task.err .task-state{color:#ff8088}
.panel{border-radius:22px;border:1px solid rgba(120,160,220,.16);background:rgba(15,24,41,.78);overflow:hidden;box-shadow:0 20px 50px rgba(0,0,0,.28)}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 18px 12px;border-bottom:1px solid rgba(120,160,220,.1)}
.panel-head h2{margin:0;font-size:15px;font-weight:700;letter-spacing:.3px}
.q{width:180px;max-width:46vw;border:1px solid rgba(120,160,220,.22);background:rgba(8,15,28,.7);color:#e9f1ff;border-radius:999px;padding:7px 13px;font-size:12px;outline:none}
.q:focus{border-color:#3fa4ff;box-shadow:0 0 0 3px rgba(47,155,255,.16)}
.list{display:flex;flex-direction:column}
.file{display:flex;align-items:center;gap:12px;padding:12px 16px;text-decoration:none;color:inherit;border-bottom:1px solid rgba(120,160,220,.08);transition:background .15s;animation:rise .28s ease both}
.file:last-child{border-bottom:0}
.file:hover{background:rgba(47,155,255,.08)}
.file:active{background:rgba(47,155,255,.14)}
.ico{width:40px;height:40px;flex:none;border-radius:12px;display:flex;align-items:center;justify-content:center;font-size:10.5px;font-weight:800;letter-spacing:.4px;color:#cbd5e1;background:rgba(148,163,184,.16)}
.ico-img{background:rgba(244,114,182,.16);color:#f9a8d4}.ico-vid{background:rgba(167,139,250,.18);color:#c4b5fd}.ico-aud{background:rgba(52,211,153,.16);color:#6ee7b7}.ico-doc{background:rgba(96,165,250,.18);color:#93c5fd}.ico-zip{background:rgba(251,191,36,.16);color:#fcd34d}.ico-app{background:rgba(251,146,60,.18);color:#fdba74}
.meta{flex:1;min-width:0;display:flex;flex-direction:column;gap:2px}
.fname{font-size:14px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fsub{font-size:11.5px;color:#8298b8}
.dl{width:36px;height:36px;flex:none;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:16px;font-weight:800;color:#8fc6ff;border:1px solid rgba(111,185,255,.3);background:rgba(47,155,255,.1);transition:all .15s}
.file:hover .dl{color:#08111f;background:#3fa4ff;border-color:#3fa4ff;transform:translateY(1px)}
.dl.dl-install{width:auto;height:32px;padding:0 14px;border-radius:999px;font-size:12px;font-weight:700;color:#06202a;background:linear-gradient(135deg,#37d399,#2f9bff);border-color:transparent;box-shadow:0 6px 18px rgba(47,155,255,.25)}
.file:hover .dl.dl-install{color:#04141c;background:linear-gradient(135deg,#5ae6b6,#5fb7ff)}
.empty{padding:46px 18px;text-align:center;color:#7f94b3}
.empty .empty-ico{color:#4b6a94;margin-bottom:10px}
.empty .t{font-size:14px;color:#b9cbe5;font-weight:600}
.empty .s{font-size:12px;margin-top:4px}
footer{text-align:center;font-size:12px;color:#63789a;margin-top:22px}
.login-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.login-card{width:100%;max-width:380px;border-radius:24px;padding:30px 26px 26px;border:1px solid rgba(120,160,220,.18);background:linear-gradient(165deg,rgba(23,38,64,.94),rgba(14,22,38,.96));box-shadow:0 30px 80px rgba(0,0,0,.45)}
.lock{width:54px;height:54px;border-radius:17px;margin:0 auto 16px;display:flex;align-items:center;justify-content:center;font-size:24px;background:linear-gradient(135deg,#2f9bff,#1a6fd0);box-shadow:0 10px 30px rgba(47,155,255,.35)}
.login-card h1{margin:0;text-align:center;font-size:19px;font-weight:800}
.login-card p{margin:6px 0 20px;text-align:center;font-size:12.5px;color:#8ea4c4}
.pin{width:100%;text-align:center;font-size:22px;letter-spacing:8px;font-weight:700;padding:12px 10px;border-radius:14px;border:1px solid rgba(120,160,220,.25);background:rgba(8,15,28,.78);color:#e9f1ff;outline:none}
.pin:focus{border-color:#3fa4ff;box-shadow:0 0 0 3px rgba(47,155,255,.16)}
.go{width:100%;margin-top:12px;padding:12px;border:0;border-radius:14px;font-size:14px;font-weight:700;color:#fff;background:linear-gradient(135deg,#2f9bff,#1a7fd4);cursor:pointer;box-shadow:0 10px 26px rgba(47,155,255,.3)}
.go:active{transform:translateY(1px)}
.err{margin:0 0 12px;text-align:center;font-size:12.5px;color:#ff8088;background:rgba(255,95,109,.1);border:1px solid rgba(255,95,109,.25);padding:8px 10px;border-radius:11px}
.lock.lock-ban{background:linear-gradient(135deg,#ff6b74,#b83245);box-shadow:0 10px 30px rgba(255,95,109,.28)}
.login-card p.sub{font-size:12px;color:#8298b8;margin:0;line-height:1.7}
@keyframes rise{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:none}}
@media (max-width:520px){
 .wrap{padding:18px 12px 40px}
 .hero{padding:20px 18px 18px;border-radius:18px}
 .hero h1{font-size:22px}
 .logo{width:38px;height:38px;border-radius:12px}
 .panel-head{padding:14px 14px 10px}
 .file{padding:11px 13px;gap:10px}
 .ico{width:36px;height:36px;border-radius:11px;font-size:9.5px}
 .fname{font-size:13.5px}
}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
"""

_SHARE_JS = """
(function(){
  var q = document.getElementById('q');
  if (q) {
    q.addEventListener('input', function(){
      var k = q.value.trim().toLowerCase();
      var rows = document.querySelectorAll('.file');
      for (var i = 0; i < rows.length; i++) {
        var n = rows[i].getAttribute('data-name') || '';
        rows[i].style.display = (!k || n.indexOf(k) >= 0) ? '' : 'none';
      }
    });
  }
  var dz = document.getElementById('drop');
  var picker = document.getElementById('picker');
  var tasks = document.getElementById('tasks');
  if (!dz || !picker || !tasks) return;
  dz.addEventListener('click', function(e){
    if (e.target && e.target.closest && e.target.closest('.task')) return;
    picker.click();
  });
  picker.addEventListener('change', function(){
    if (picker.files && picker.files.length) uploadAll(picker.files);
    picker.value = '';
  });
  ['dragenter','dragover'].forEach(function(ev){
    dz.addEventListener(ev, function(e){ e.preventDefault(); dz.classList.add('over'); });
  });
  ['dragleave','drop'].forEach(function(ev){
    dz.addEventListener(ev, function(e){ e.preventDefault(); dz.classList.remove('over'); });
  });
  dz.addEventListener('drop', function(e){
    var f = e.dataTransfer && e.dataTransfer.files;
    if (f && f.length) uploadAll(f);
  });
  function uploadAll(list){
    var arr = Array.prototype.slice.call(list);
    var chain = Promise.resolve();
    var failed = 0;
    arr.forEach(function(file){
      chain = chain.then(function(){ return uploadOne(file).then(function(ok){ if (!ok) failed++; }); });
    });
    chain.then(function(){
      if (failed) alert(failed + ' 个文件上传失败，请检查后重试');
      location.reload();
    });
  }
  function uploadOne(file){
    return new Promise(function(resolve){
      var row = document.createElement('div');
      row.className = 'task';
      var top = document.createElement('div');
      top.className = 'task-top';
      var nm = document.createElement('span');
      nm.className = 'task-name';
      nm.textContent = file.name;
      var st = document.createElement('span');
      st.className = 'task-state';
      st.textContent = '等待中';
      top.appendChild(nm); top.appendChild(st);
      var bar = document.createElement('div');
      bar.className = 'bar';
      var fill = document.createElement('i');
      bar.appendChild(fill);
      row.appendChild(top); row.appendChild(bar);
      tasks.appendChild(row);
      var xhr = new XMLHttpRequest();
      xhr.open('POST', '/upload?name=' + encodeURIComponent(file.name), true);
      xhr.upload.onprogress = function(e){
        if (e.lengthComputable) {
          var pct = Math.round(e.loaded / e.total * 100);
          st.textContent = pct + '%';
          fill.style.width = pct + '%';
        }
      };
      xhr.onload = function(){
        var ok = xhr.status === 200;
        row.className = 'task ' + (ok ? 'ok' : 'err');
        fill.style.width = '100%';
        if (ok) { st.textContent = '完成'; }
        else {
          var msg = '失败';
          try { msg = JSON.parse(xhr.responseText).error || msg; } catch(err) {}
          st.textContent = msg;
        }
        resolve(ok);
      };
      xhr.onerror = function(){
        row.className = 'task err';
        st.textContent = '网络错误';
        resolve(false);
      };
      xhr.send(file);
    });
  }
})();
"""

_SHARE_PAGE_TPL = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#070d18">
<title>文件共享 · SmartRoute</title>
<style>__CSS__</style>
</head>
<body>
<main class="wrap">
  <header class="top">
    <div class="brand">
      <div class="logo">SR</div>
      <div>
        <div class="t1">SmartRoute · 文件共享</div>
        <div class="t2"><span class="dot"></span>局域网在线</div>
      </div>
    </div>
    __LOGOUT__
  </header>

  <section class="hero">
    <div class="eyebrow">LAN FILE SHARE</div>
    <h1>同一 Wi‑Fi，直接取文件</h1>
    <p>手机、平板、另一台电脑，用浏览器打开这个地址就能下载；不用装 App，也不走外网。</p>
    <div class="chips">__CHIPS__</div>
  </section>

  __UPLOADER__

  <section class="panel">
    <div class="panel-head">
      <h2>共享文件</h2>
      <input id="q" class="q" placeholder="搜索文件名…" autocomplete="off" __QSTYLE__>
    </div>
    <div class="list">__ROWS__</div>
  </section>

  <footer>SmartRoute 局域网文件共享 · 只在当前网络内可访问，离开这个 Wi‑Fi 就打不开</footer>
</main>
<script>__JS__</script>
</body>
</html>
"""

_SHARE_UPLOADER_TPL = """  <section class="dropzone" id="drop">
    <input id="picker" type="file" multiple hidden>
    <div class="dz-icon">↑</div>
    <div class="dz-title">点击选择文件，或把文件拖到这里上传</div>
    <div class="dz-sub">可以一次选多个 · 单个文件最大 __MAXUP__</div>
    <div id="tasks" class="tasks"></div>
  </section>
"""

_SHARE_LOGIN_TPL = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#070d18">
<title>输入口令 · SmartRoute 文件共享</title>
<style>__CSS__</style>
</head>
<body>
<div class="login-wrap">
  <div class="login-card">
    <div class="lock">🔒</div>
    <h1>该文件共享已设置访问口令</h1>
    <p>请输入电脑上显示的访问口令</p>
    <form method="post" action="/login" autocomplete="off">
      __ERR__
      <input class="pin" name="pin" type="password" inputmode="numeric" maxlength="32" placeholder="口令" autofocus autocomplete="off">
      <button class="go" type="submit">进入文件共享</button>
    </form>
  </div>
</div>
</body>
</html>
"""


_SHARE_BLOCKED_TPL = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#070d18">
<title>未授权设备 · SmartRoute 文件共享</title>
<style>__CSS__</style>
</head>
<body>
<div class="login-wrap">
  <div class="login-card">
    <div class="lock lock-ban">
      <svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="10" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><path d="M9.5 14.5l5 3M14.5 14.5l-5 3"/></svg>
    </div>
    <h1>此分享已锁定给指定设备</h1>
    <p>分享对象：__NAME__</p>
    <p class="sub">当前设备（__IP__）不在授权范围内。<br>如果这正是接收方的设备，请确认连着同一个 Wi‑Fi；如果要换设备接收，请在电脑端「文件共享 → 分享对象」里重新锁定。</p>
  </div>
</div>
</body>
</html>
"""


def _share_blocked_html(dev_name, client_ip=""):
    page = _SHARE_BLOCKED_TPL.replace("__CSS__", _SHARE_CSS)
    page = page.replace("__NAME__", html.escape(str(dev_name or "指定设备")))
    page = page.replace("__IP__", html.escape(str(client_ip or "未知")))
    return page


def _share_ext_style(name):
    """按扩展名给文件配个颜色标签（用扩展名文字代替 emoji，各平台渲染一致）"""
    ext = os.path.splitext(str(name))[1].lower().lstrip(".")
    tag = (ext[:4].upper() if ext else "") or "FILE"
    if ext in ("jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "heic", "ico", "tif", "tiff"):
        return "ico-img", tag
    if ext in ("mp4", "mkv", "mov", "avi", "wmv", "webm", "flv", "m4v", "ts", "rmvb"):
        return "ico-vid", tag
    if ext in ("mp3", "wav", "flac", "aac", "ogg", "m4a", "wma", "ape"):
        return "ico-aud", tag
    if ext in ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "md",
               "csv", "json", "rtf", "epub"):
        return "ico-doc", tag
    if ext in ("zip", "rar", "7z", "tar", "gz", "bz2", "xz", "iso"):
        return "ico-zip", tag
    if ext in ("apk", "exe", "msi", "dmg", "deb", "bat", "cmd", "jar", "ipa"):
        return "ico-app", tag
    return "", tag


def _share_row_html(f, install=False):
    name = str(f.get("name") or "")
    cls, icon = _share_ext_style(name)
    href = "/f/" + quote(name, safe="")
    mtime = time.strftime("%m-%d %H:%M", time.localtime(float(f.get("mtime") or 0)))
    if install and name.lower().endswith(".apk"):
        dl = '<span class="dl dl-install">安装</span>'
    else:
        dl = '<span class="dl">↓</span>'
    return ('<a class="file" href="%s" download data-name="%s">'
            '<span class="ico %s">%s</span>'
            '<span class="meta"><span class="fname">%s</span>'
            '<span class="fsub">%s · %s</span></span>'
            '%s</a>') % (
        href, html.escape(name.lower(), quote=True), cls, icon,
        html.escape(name), _fmt_size(f.get("size")), mtime, dl)


def _share_page_html(files, stats=None, upload=False, has_pin=False,
                     max_upload=SHARE_MAX_UPLOAD, locked_name=""):
    stats = stats or {}
    total = sum(int(f.get("size") or 0) for f in files)
    if files:
        rows_html = "".join(_share_row_html(f, install=bool(locked_name)) for f in files)
    else:
        rows_html = ('<div class="empty">'
                     '<svg class="empty-ico" viewBox="0 0 48 48" width="46" height="46" fill="none" '
                     'stroke="currentColor" stroke-width="2.4" stroke-linecap="round" '
                     'stroke-linejoin="round"><path d="M6 14a4 4 0 0 1 4-4h9l4 5h15a4 4 0 0 1 4 4v15a4 4 0 0 1-4 4H10a4 4 0 0 1-4-4V14z"/></svg>'
                     '<div class="t">共享文件夹还是空的</div>'
                     '<div class="s">在电脑上点「+ 添加文件」，文件就会出现在这里</div></div>')
    chips = ['<span class="chip">%d 个文件</span>' % len(files),
             '<span class="chip alt">总计 %s</span>' % _fmt_size(total)]
    if locked_name:
        chips.insert(0, '<span class="chip lockchip">已锁定 · 仅「%s」可访问</span>'
                     % html.escape(str(locked_name)))
    if stats.get("downloads"):
        chips.append('<span class="chip">已下载 %d 次</span>' % int(stats["downloads"]))
    if stats.get("uploads"):
        chips.append('<span class="chip alt">已上传 %d 次</span>' % int(stats["uploads"]))
    uploader = (_SHARE_UPLOADER_TPL.replace("__MAXUP__", _fmt_size(max_upload))
                if upload else "")
    page = _SHARE_PAGE_TPL
    page = page.replace("__CSS__", _SHARE_CSS)
    page = page.replace("__ROWS__", rows_html)
    page = page.replace("__CHIPS__", "".join(chips))
    page = page.replace("__UPLOADER__", uploader)
    page = page.replace("__LOGOUT__",
                        '<a class="logout" href="/logout">退出</a>' if has_pin else "")
    page = page.replace("__JS__", _SHARE_JS)
    page = page.replace("__QSTYLE__", "" if files else 'style="display:none"')
    return page


def _share_login_html(error=""):
    err = ('<div class="err">%s</div>' % html.escape(error)) if error else ""
    return _SHARE_LOGIN_TPL.replace("__CSS__", _SHARE_CSS).replace("__ERR__", err)


class ShareServer(_ListenPortMixin, ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


class ShareHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SmartRouteShare/1.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    # ---------- 公共工具 ----------
    def _ip_allowed(self):
        """来源设备是否允许访问共享（锁定后只有锁定设备 + 本机放行）"""
        try:
            ip = self.client_address[0]
        except Exception:
            ip = ""
        return share_ip_allowed(ip)

    def _authed(self):
        if share_device_ip():
            # 锁定设备已在入口按 IP 校验过，直接放行，不再要求口令
            return True
        pin = str(share_cfg().get("pin") or "").strip()
        if not pin:
            return True
        raw = self.headers.get("Cookie") or ""
        want = _share_token(pin)
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sr_share" and hmac.compare_digest(v, want):
                return True
        return False

    def _content_length(self):
        raw = self.headers.get("Content-Length")
        if raw is None:
            return None
        try:
            n = int(raw)
        except Exception:
            return None
        return n if n >= 0 else None

    def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def _send_json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False),
                   "application/json; charset=utf-8")

    # ---------- GET / HEAD ----------
    def do_GET(self):
        try:
            if not self._ip_allowed():
                self._send(403, _share_blocked_html(share_device_name(),
                                                    self.client_address[0]),
                           "text/html; charset=utf-8")
                return
            parts = urlsplit(self.path)
            path = unquote(parts.path)
            if path in ("/", "/index.html"):
                self._handle_index()
            elif path == "/logout":
                self._send(303, b"", "text/plain; charset=utf-8", {
                    "Location": "/",
                    "Set-Cookie": "sr_share=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
                })
            elif path.startswith("/f/"):
                self._handle_download(path[3:])
            elif path == "/favicon.ico":
                self._send(204, b"")
            else:
                self._send(404, "404 · 页面不存在")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception as e:
            try:
                self._send(500, "服务器内部错误：%s" % e)
            except Exception:
                pass

    do_HEAD = do_GET

    def _handle_index(self):
        if not self._authed():
            self._send(200, _share_login_html(), "text/html; charset=utf-8")
            return
        # 打开页面就记下设备 UA 里的型号名（扫描列表里能显示型号；锁定设备还自动补全名字）
        ip = self.client_address[0]
        try:
            visitor = record_share_visitor(ip, self.headers.get("User-Agent"))
        except Exception:
            visitor = ""
        locked_ip = share_device_ip()
        if locked_ip and ip == locked_ip and visitor:
            try:
                dev = share_device()
                cur = str(dev.get("name") or "").strip()
                # 空名直接填；泛化名（安卓手机/Windows 电脑）升级成具体型号；自己改过的名字不动
                if not cur or _ua_rank(visitor) > _ua_rank(cur):
                    dev["name"] = visitor[:40]
                    save_rules_quiet()
                    log("已自动识别锁定设备：%s" % visitor, "自动")
            except Exception:
                pass
        files = share_files()
        with SHARE_STATS_LOCK:
            snap = dict(SHARE_STATS)
        locked = share_device_name() if locked_ip else ""
        page = _share_page_html(files, snap,
                                upload=bool(share_cfg().get("allow_upload")),
                                has_pin=bool(str(share_cfg().get("pin") or "").strip()) and not locked,
                                locked_name=locked)
        self._send(200, page, "text/html; charset=utf-8")

    def _handle_download(self, name):
        if not self._authed():
            self._send(401, "需要访问口令：请先打开首页输入口令，再点文件下载。")
            return
        if (not name or name.startswith(".") or "/" in name or "\\" in name
                or "\x00" in name):
            self._send(404, "文件不存在")
            return
        root = share_dir().resolve()
        try:
            target = (root / name).resolve()
        except Exception:
            self._send(404, "文件不存在")
            return
        if target.parent != root or not target.is_file():
            self._send(404, "文件不存在")
            return
        try:
            total = int(target.stat().st_size)
            f = open(str(target), "rb")
        except Exception:
            self._send(404, "文件不存在")
            return
        try:
            ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
            start, end, partial = 0, max(0, total - 1), False
            rng = (self.headers.get("Range") or "").strip()
            if rng.startswith("bytes=") and "," not in rng and total > 0:
                a, sep, b = rng[6:].strip().partition("-")
                if sep:
                    try:
                        if a == "":
                            n = int(b)
                            if n > 0:
                                start, end, partial = max(0, total - n), total - 1, True
                        else:
                            start = int(a)
                            end = min(int(b) if b else total - 1, total - 1)
                            if not (0 <= start <= end):
                                self._send(416, b"", "text/plain; charset=utf-8",
                                           {"Content-Range": "bytes */%d" % total})
                                return
                            partial = True
                    except ValueError:
                        start, end, partial = 0, total - 1, False
            length = (end - start + 1) if total > 0 else 0
            self.send_response(206 if partial else 200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            if partial:
                self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, total))
            ascii_name = target.name.encode("ascii", "ignore").decode() or "download"
            ascii_name = ascii_name.replace('"', "")
            self.send_header(
                "Content-Disposition",
                'attachment; filename="%s"; filename*=UTF-8\'\'%s'
                % (ascii_name, quote(target.name, safe="")))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command == "HEAD":
                return
            sent = 0
            if total > 0:
                f.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = f.read(min(256 * 1024, remaining))
                    if not chunk:
                        break
                    try:
                        self.wfile.write(chunk)
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                        break
                    remaining -= len(chunk)
                    sent += len(chunk)
            _share_bump("downloads", 1)
            _share_bump("sent", sent)
            if start == 0:
                log("局域网共享：%s 下载了「%s」（%s）"
                    % (self.client_address[0], target.name, _fmt_size(sent)), "自动")
        finally:
            try:
                f.close()
            except Exception:
                pass

    # ---------- POST ----------
    def do_POST(self):
        try:
            if not self._ip_allowed():
                self._send(403, _share_blocked_html(share_device_name(),
                                                    self.client_address[0]),
                           "text/html; charset=utf-8")
                return
            parts = urlsplit(self.path)
            if parts.path == "/login":
                self._handle_login()
            elif parts.path == "/upload":
                self._handle_upload(parts)
            else:
                self._send(404, "404")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception as e:
            try:
                self._send_json(500, {"ok": False, "error": str(e)})
            except Exception:
                pass

    def _handle_login(self):
        length = self._content_length()
        if length is None or length > 4096:
            self._send(400, "请求无效")
            return
        body = self.rfile.read(length).decode("utf-8", "replace")
        pin = ""
        for k, v in parse_qsl(body, keep_blank_values=True):
            if k == "pin":
                pin = v.strip()
        want = str(share_cfg().get("pin") or "").strip()
        if want and hmac.compare_digest(pin, want):
            self._send(303, b"", "text/plain; charset=utf-8", {
                "Location": "/",
                "Set-Cookie": ("sr_share=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"
                               % _share_token(want)),
            })
        else:
            self._send(401, _share_login_html(error="口令不对，再试一次"), "text/html; charset=utf-8")

    def _handle_upload(self, parts):
        if not self._authed():
            self._send_json(401, {"ok": False, "error": "需要访问口令"})
            return
        if not bool(share_cfg().get("allow_upload")):
            self._send_json(403, {"ok": False, "error": "本机未开启上传"})
            return
        qs = parse_qs(parts.query)
        name = _share_safe_name((qs.get("name") or [""])[0])
        if not name:
            self._send_json(400, {"ok": False, "error": "文件名无效"})
            return
        length = self._content_length()
        if length is None:
            self._send_json(411, {"ok": False, "error": "缺少 Content-Length"})
            return
        if length > SHARE_MAX_UPLOAD:
            self._send_json(413, {"ok": False, "error": "超过单个文件大小上限"})
            return
        folder = share_dir()
        try:
            folder.mkdir(parents=True, exist_ok=True)
            target = _share_unique_path(folder, name)
            tmp = folder / (".upload-%s.part" % os.urandom(4).hex())
            remaining = length
            got = 0
            try:
                with open(str(tmp), "wb") as f:
                    while remaining > 0:
                        chunk = self.rfile.read(min(256 * 1024, remaining))
                        if not chunk:
                            raise ValueError("上传中断")
                        f.write(chunk)
                        remaining -= len(chunk)
                        got += len(chunk)
                if target.exists():
                    target = _share_unique_path(folder, name)
                os.replace(str(tmp), str(target))
            except Exception:
                try:
                    tmp.unlink()
                except Exception:
                    pass
                raise
        except Exception as e:
            self._send_json(500, {"ok": False, "error": "保存失败：%s" % e})
            return
        SHARE_REV[0] += 1
        _share_bump("uploads", 1)
        _share_bump("recv", got)
        log("局域网共享：%s 上传了「%s」（%s）"
            % (self.client_address[0], target.name, _fmt_size(got)), "自动")
        self._send_json(200, {"ok": True, "name": target.name, "size": got})


def start_share_server(port=None):
    """启动局域网文件共享服务，返回 (是否成功, 错误说明)"""
    global SHARE_SERVER, SHARE_PORT
    if SHARE_SERVER is not None:
        return True, ""
    try:
        p = share_port() if port is None else int(port)
    except Exception:
        p = DEFAULT_SHARE_PORT
    try:
        srv = ShareServer(("0.0.0.0", p), ShareHandler)
    except Exception as e:
        return False, "端口 %s 无法监听：%s" % (p, e)
    SHARE_SERVER = srv
    SHARE_PORT = int(srv.server_address[1])
    with SHARE_STATS_LOCK:
        SHARE_STATS["started"] = time.time()
    threading.Thread(target=srv.serve_forever, name="share-server", daemon=True).start()
    return True, ""


def stop_share_server():
    global SHARE_SERVER
    srv = SHARE_SERVER
    SHARE_SERVER = None
    if srv is None:
        return
    try:
        srv.shutdown()
    except Exception:
        pass
    try:
        srv.server_close()
    except Exception:
        pass


def share_running():
    return SHARE_SERVER is not None


# ============================================================
# 托盘（纯系统 API，无第三方依赖）
# ============================================================
# 托盘回调消息：用 WM_APP 区段，避开 Tk 自己使用的消息号
TRAY_CALLBACK_MSG = 0x8000 + 100


class TrayIcon:
    """托盘图标：注册失败（如登录初期任务栏还没就绪）会自动重试；
    重试耗尽而主窗口仍藏着时主动把窗口显示出来，避免变成看不见的幽灵进程。"""

    MAX_RETRY = 30

    def __init__(self, hwnd, icon_path, on_show, on_exit, root=None):
        self.hwnd = hwnd
        self.icon_path = icon_path
        self.on_show = on_show
        self.on_exit = on_exit
        self.root = root
        self.hicon = None
        self.notify = None
        self.added = False
        self._retries = 0
        if IS_WIN:
            self.add()

    def add(self):
        """注册 / 刷新托盘图标，返回是否成功；失败会自动安排重试"""
        if not IS_WIN:
            return False
        try:
            if not self.hicon:
                self.hicon = _load_tray_icon(self.icon_path)
            if self.notify is None:
                self.notify = NOTIFYICONDATAW()
                self.notify.cbSize = ctypes.sizeof(self.notify)
                self.notify.hwnd = self.hwnd
                self.notify.uID = 1001
                self.notify.uFlags = 1 | 2 | 4  # MESSAGE | ICON | TIP
                self.notify.uCallbackMessage = TRAY_CALLBACK_MSG
                self.notify.szTip = "智能路由 · 自动分流"
            self.notify.hIcon = self.hicon
            ok = bool(shell32.Shell_NotifyIconW(0, ctypes.byref(self.notify)))  # NIM_ADD
            if not ok:
                ok = bool(shell32.Shell_NotifyIconW(1, ctypes.byref(self.notify)))  # NIM_MODIFY
            self.added = ok
            if ok:
                self._retries = 0
            else:
                if self._retries == 0:
                    log("托盘图标暂时创建失败（可能是任务栏尚未就绪），正在重试…", "警告")
                self._schedule_retry()
            return ok
        except Exception as e:
            self.added = False
            if self._retries == 0:
                log("托盘图标创建失败：%s" % e, "警告")
            self._schedule_retry()
            return False

    def readd(self):
        """资源管理器重启（TaskbarCreated）后重新挂上托盘图标"""
        self.added = False
        self._retries = 0
        return self.add()

    def _schedule_retry(self):
        if self.root is None:
            return
        if self._retries >= self.MAX_RETRY:
            # 一直建不起来：如果窗口正藏着，就把它显示出来，保证用户还找得到程序
            try:
                if self.root.state() == "withdrawn" and callable(self.on_show):
                    self.root.after(0, self.on_show)
            except Exception:
                pass
            return
        self._retries += 1
        try:
            self.root.after(1000, self._retry_tick)
        except Exception:
            pass

    def _retry_tick(self):
        if not IS_WIN or self.added:
            return
        if self.root is not None:
            try:
                if not self.root.winfo_exists():
                    return
            except Exception:
                return
        self.add()

    def remove(self):
        if self.added and self.notify and IS_WIN:
            try:
                shell32.Shell_NotifyIconW(2, ctypes.byref(self.notify))  # NIM_DELETE
            except Exception:
                pass
        self.added = False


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

    # 64 位下必须声明参数 / 返回值类型，否则句柄和指针会被截断成 32 位
    # （不声明时 LoadImageW 返回的 HICON 会被截断，SetWindowLongPtrW 传指针直接抛 OverflowError）
    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL
    user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                                  ctypes.c_int, ctypes.c_int, wintypes.UINT]
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
    user32.LoadIconW.restype = wintypes.HANDLE


def _load_tray_icon(icon_path):
    """加载托盘图标：优先 ico 文件；失败退回系统默认图标，避免用空句柄注册出空白图标"""
    if not IS_WIN:
        return None
    h = None
    try:
        if icon_path and Path(str(icon_path)).exists():
            h = user32.LoadImageW(0, str(icon_path), 1, 0, 0, 0x10)  # IMAGE_ICON, LR_LOADFROMFILE
    except Exception:
        h = None
    if not h:
        try:
            h = user32.LoadIconW(None, 32512)  # IDI_APPLICATION 兜底
        except Exception:
            h = None
    return h or None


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
    dom_tab.rowconfigure(2, weight=1)
    dom_tab.columnconfigure(0, weight=1)
    ttk.Label(dom_tab, text="处理方式：直连 = 不经过代理，代理 = 走你的代理软件。"
              "下面的开关决定域名规则和进程规则谁先生效。",
              foreground=MUTED, wraplength=760).grid(row=0, column=0, sticky="w", pady=(0, 8))
    dom_first_row = ttk.Frame(dom_tab)
    dom_first_row.grid(row=1, column=0, sticky="ew", pady=(0, 8))
    dom_first_var = tk.BooleanVar(value=bool(RULES.get("domain_first")))

    def on_dom_first():
        want = bool(dom_first_var.get())
        RULES["domain_first"] = want
        save_rules_quiet()
        eng = globals().get("RULES_ENGINE")
        if eng is not None:
            try:
                eng.reload(RULES)
            except Exception:
                pass
        log("域名规则优先已%s：%s" % (
            "开启：先按域名规则分流，再按进程规则（浏览器走代理时，设了直连的域名仍直连）"
            if want else "关闭：先按进程规则分流，再按域名规则（默认）"),
            "自动")

    ToggleSwitch(dom_first_row, "域名规则优先（先按域名分流，再按进程）", dom_first_var,
                 command=on_dom_first, parent_bg=BG).pack(side="left")
    dom_box = ttk.Frame(dom_tab, style="Card.TFrame")
    dom_box.grid(row=2, column=0, sticky="nsew")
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
    dbtns.grid(row=3, column=0, sticky="ew", pady=(10, 4))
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

    # ---------- 文件共享（局域网互传） ----------
    share_tab = ttk.Frame(content, padding=12)
    _register_page(share_tab, "文件共享")
    share_tab.columnconfigure(0, weight=1)
    share_tab.rowconfigure(3, weight=1, minsize=120)   # 伸缩空间全给文件列表

    def _wrap_to_width(lbl, pad=30):
        """让说明文字随窗口宽度自动折行（窗口窄也不横向溢出）"""
        def _on_cfg(e):
            w = max(220, int(e.width) - pad)
            if getattr(lbl, "_wrap_w", None) != w:
                lbl._wrap_w = w
                try:
                    lbl.configure(wraplength=w)
                except Exception:
                    pass
        lbl.bind("<Configure>", _on_cfg)

    share_lead = ttk.Label(
        share_tab, foreground=MUTED, justify="left", wraplength=520,
        text="手机 / 平板连同一 Wi‑Fi，打开地址即可直接下载（免口令）；锁定分享对象后仅它能访问，APK 可直推安装。")
    share_lead.grid(row=0, column=0, sticky="ew", pady=(0, 6))
    _wrap_to_width(share_lead)

    # 状态卡：开关 + 地址；端口 / 口令 / 上传 / 文件夹收进「设置」折叠区
    share_hero = tk.Frame(share_tab, bg=CARD, highlightthickness=1,
                          highlightbackground="#22324d")
    share_hero.grid(row=1, column=0, sticky="ew")
    share_hero.columnconfigure(0, weight=1)
    tk.Frame(share_hero, bg=ACCENT, height=3).grid(row=0, column=0, sticky="ew")

    share_head = tk.Frame(share_hero, bg=CARD)
    share_head.grid(row=1, column=0, sticky="ew", padx=16, pady=(9, 0))
    share_stat_var = tk.StringVar(value="")
    tk.Label(share_head, textvariable=share_stat_var, bg=CARD, fg=MUTED,
             font=("微软雅黑", 9)).pack(side="right")
    share_en_var = tk.BooleanVar(value=False)
    ToggleSwitch(share_head, "开启局域网共享", share_en_var,
                 command=lambda: on_share_toggle(), parent_bg=CARD,
                 width=50, height=26, font=("微软雅黑", 11, "bold"),
                 padx=8).pack(side="left")
    share_state_var = tk.StringVar(value="")
    share_state_lbl = tk.Label(share_head, textvariable=share_state_var,
                               bg=CARD, fg=MUTED, font=("微软雅黑", 10, "bold"))
    share_state_lbl.pack(side="left", padx=10)

    share_url_row = tk.Frame(share_hero, bg=CARD)
    share_url_row.grid(row=2, column=0, sticky="ew", padx=16, pady=(7, 0))
    share_url_var = tk.StringVar(value="")
    share_url_lbl = tk.Label(share_url_row, textvariable=share_url_var, bg="#0d1a2c",
                             fg=ACCENT, font=("Consolas", 14, "bold"), anchor="w",
                             padx=12, pady=7, highlightthickness=1,
                             highlightbackground="#22324d")
    share_url_lbl.pack(side="left", fill="x", expand=True)
    btn(share_url_row, "复制地址", kind="accent", command=lambda: copy_share_url(),
        padx=11, pady=6, font=("微软雅黑", 9)).pack(side="right", padx=(8, 0))
    btn(share_url_row, "打开网页", command=lambda: open_share_page(),
        padx=11, pady=6, font=("微软雅黑", 9)).pack(side="right", padx=(6, 0))

    share_alt_var = tk.StringVar(value="")
    share_alt_lbl = tk.Label(share_hero, textvariable=share_alt_var, bg=CARD, fg=MUTED,
                             font=("微软雅黑", 9), anchor="w", justify="left")
    share_alt_lbl.grid(row=3, column=0, sticky="ew", padx=18, pady=(3, 0))
    _wrap_to_width(share_alt_lbl)

    # 折叠条：设置（端口 / 口令 / 上传 / 文件夹）
    share_set_open = [False]
    share_set_bar = tk.Frame(share_hero, bg=CARD, cursor="hand2")
    share_set_bar.grid(row=4, column=0, sticky="ew", padx=16, pady=(6, 9))
    share_set_toggle_var = tk.StringVar(value="")
    share_set_lbl = tk.Label(share_set_bar, textvariable=share_set_toggle_var, bg=CARD,
                             fg=MUTED, font=("微软雅黑", 9), anchor="w", cursor="hand2")
    share_set_lbl.pack(side="left", fill="x", expand=True)

    share_set_body = tk.Frame(share_hero, bg=CARD)
    share_set_body.grid(row=5, column=0, sticky="ew", padx=16, pady=(0, 10))
    share_set_body.grid_remove()

    share_dir_row = tk.Frame(share_set_body, bg=CARD)
    share_dir_row.pack(fill="x", pady=(0, 6))
    btn(share_dir_row, "打开文件夹", command=lambda: open_share_folder(),
        padx=12, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="right")
    btn(share_dir_row, "更换文件夹", command=lambda: choose_share_folder(),
        padx=12, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="right", padx=(0, 8))
    tk.Label(share_dir_row, text="共享文件夹", bg=CARD, fg=MUTED,
             font=("微软雅黑", 9)).pack(side="left")
    share_dir_var = tk.StringVar(value="")
    tk.Label(share_dir_row, textvariable=share_dir_var, bg=CARD, fg=FG, anchor="w",
             font=("微软雅黑", 9)).pack(side="left", fill="x", expand=True, padx=(8, 8))

    share_opt_row = tk.Frame(share_set_body, bg=CARD)
    share_opt_row.pack(fill="x")
    tk.Label(share_opt_row, text="端口", bg=CARD, fg=MUTED,
             font=("微软雅黑", 9)).pack(side="left")
    share_port_var = tk.StringVar(value=str(share_port()))
    share_port_entry = ttk.Entry(share_opt_row, textvariable=share_port_var, width=6)
    share_port_entry.pack(side="left", padx=(6, 5))
    btn(share_opt_row, "应用", command=lambda: apply_share_port(),
        padx=10, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="left")
    tk.Label(share_opt_row, text="访问口令", bg=CARD, fg=MUTED,
             font=("微软雅黑", 9)).pack(side="left", padx=(18, 0))
    share_pin_var = tk.StringVar(value="")
    share_pin_entry = ttk.Entry(share_opt_row, textvariable=share_pin_var, width=9,
                                show="•")
    share_pin_entry.pack(side="left", padx=(6, 5))
    btn(share_opt_row, "保存", command=lambda: save_share_pin(),
        padx=10, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="left")
    share_up_var = tk.BooleanVar(value=False)
    ToggleSwitch(share_opt_row, "允许上传", share_up_var,
                 command=lambda: on_share_upload(), parent_bg=CARD,
                 width=44, height=22, font=("微软雅黑", 9),
                 padx=8).pack(side="left", padx=(16, 0))

    # 分享对象：可折叠（已锁定时默认收起，把空间留给文件列表）
    share_dev_card = tk.Frame(share_tab, bg=CARD, highlightthickness=1,
                              highlightbackground="#22324d")
    share_dev_card.grid(row=2, column=0, sticky="ew", pady=(8, 0))
    share_dev_card.columnconfigure(0, weight=1)

    share_dev_head = tk.Frame(share_dev_card, bg=CARD, cursor="hand2")
    share_dev_head.grid(row=0, column=0, sticky="ew", padx=16, pady=(8, 8))
    # 按钮先 pack 到右侧，窄窗口下优先级最高
    btn(share_dev_head, "推送到锁定设备", kind="accent", command=lambda: push_file_clicked(),
        padx=12, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="right")
    share_scan_btn = btn(share_dev_head, "扫描局域网设备", command=lambda: scan_lan_clicked(),
                         padx=12, pady=5, font=("微软雅黑", 9), parent_bg=CARD)
    share_scan_btn.pack(side="right", padx=(0, 8))
    share_dev_open = [True]
    share_dev_tog_var = tk.StringVar(value="▾ 分享对象")
    share_dev_tog_lbl = tk.Label(share_dev_head, textvariable=share_dev_tog_var, bg=CARD,
                                 fg=FG, font=("微软雅黑", 11, "bold"), cursor="hand2")
    share_dev_tog_lbl.pack(side="left")
    share_dev_state_var = tk.StringVar(value="")
    share_dev_state_lbl = tk.Label(share_dev_head, textvariable=share_dev_state_var,
                                   bg=CARD, fg=MUTED, font=("微软雅黑", 9, "bold"),
                                   cursor="hand2")
    share_dev_state_lbl.pack(side="left", padx=(10, 0))

    share_dev_body = tk.Frame(share_dev_card, bg=CARD)
    share_dev_body.grid(row=1, column=0, sticky="ew")
    share_dev_body.columnconfigure(0, weight=1)

    share_pick_row = tk.Frame(share_dev_body, bg=CARD)
    share_pick_row.grid(row=0, column=0, sticky="ew", padx=16, pady=(0, 0))
    tk.Label(share_pick_row, text="已发现设备", bg=CARD, fg=MUTED,
             font=("微软雅黑", 9)).pack(side="left")
    share_pick_var = tk.StringVar(value="")
    share_pick_combo = ttk.Combobox(share_pick_row, textvariable=share_pick_var,
                                    state="readonly", width=40)
    share_pick_combo.pack(side="left", fill="x", expand=True, padx=(8, 0))
    share_pick_combo.bind("<<ComboboxSelected>>", lambda e: on_share_pick())
    share_pick_var.set("（还没扫描 · 可直接在下面填 IP 和名称）")

    share_form_row = tk.Frame(share_dev_body, bg=CARD)
    share_form_row.grid(row=1, column=0, sticky="ew", padx=16, pady=(7, 0))
    tk.Label(share_form_row, text="IP 地址", bg=CARD, fg=MUTED,
             font=("微软雅黑", 9)).pack(side="left")
    share_ip_var = tk.StringVar(value="")
    share_ip_entry = ttk.Entry(share_form_row, textvariable=share_ip_var, width=14)
    share_ip_entry.pack(side="left", padx=(6, 12))
    tk.Label(share_form_row, text="设备名称", bg=CARD, fg=MUTED,
             font=("微软雅黑", 9)).pack(side="left")
    share_name_var = tk.StringVar(value="")
    share_name_entry = ttk.Entry(share_form_row, textvariable=share_name_var, width=14)
    share_name_entry.pack(side="left", padx=(6, 10))
    btn(share_form_row, "锁定到此设备", kind="accent", command=lambda: lock_share_clicked(),
        padx=11, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="left")
    btn(share_form_row, "解除锁定", command=lambda: unlock_share_clicked(),
        padx=11, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="left", padx=(6, 0))

    share_dev_tip_var = tk.StringVar(value="")
    share_dev_tip_lbl = tk.Label(share_dev_body, textvariable=share_dev_tip_var, bg=CARD,
                                 fg=MUTED, font=("微软雅黑", 9), anchor="w",
                                 justify="left", wraplength=560)
    share_dev_tip_lbl.grid(row=2, column=0, sticky="ew", padx=18, pady=(6, 9))
    _wrap_to_width(share_dev_tip_lbl, pad=40)

    def _update_share_set_bar():
        arrow = "▾ " if share_set_open[0] else "▸ "
        sc = share_cfg()
        pin_on = bool(str(sc.get("pin") or "").strip())
        parts = [
            L("端口 %d") % share_port(),
            L("口令") + (" " + L("开") if pin_on else " " + L("关")),
            L("上传") + (" " + L("开") if sc.get("allow_upload") else " " + L("关")),
            L("文件夹") + " " + (share_dir().name or str(share_dir())),
        ]
        share_set_toggle_var.set(arrow + L("设置") + "：" + " · ".join(parts))

    def _toggle_share_set(_e=None):
        share_set_open[0] = not share_set_open[0]
        if share_set_open[0]:
            share_set_body.grid()
        else:
            share_set_body.grid_remove()
        _update_share_set_bar()

    for _w in (share_set_bar, share_set_lbl):
        _w.bind("<Button-1>", _toggle_share_set)

    def _set_share_dev_open(open_it):
        share_dev_open[0] = bool(open_it)
        share_dev_tog_var.set(("▾ " if share_dev_open[0] else "▸ ") + L("分享对象"))
        if share_dev_open[0]:
            share_dev_body.grid()
        else:
            share_dev_body.grid_remove()

    def _toggle_share_dev(_e=None):
        _set_share_dev_open(not share_dev_open[0])

    for _w in (share_dev_head, share_dev_tog_lbl, share_dev_state_lbl):
        _w.bind("<Button-1>", _toggle_share_dev)

    # 文件列表卡片（占满剩余高度）
    share_files_card = tk.Frame(share_tab, bg=CARD, highlightthickness=1,
                                highlightbackground="#22324d")
    share_files_card.grid(row=3, column=0, sticky="nsew", pady=(8, 0))
    share_files_card.rowconfigure(1, weight=1)
    share_files_card.columnconfigure(0, weight=1)

    share_fhead = tk.Frame(share_files_card, bg=CARD)
    share_fhead.grid(row=0, column=0, sticky="ew", padx=14, pady=(9, 7))
    btn(share_fhead, "刷新", command=lambda: refresh_share(force=True),
        padx=12, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="right")
    btn(share_fhead, "删除选中", kind="danger", command=lambda: delete_share_selected(),
        padx=12, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="right", padx=(0, 8))
    btn(share_fhead, "+ 添加文件", kind="accent", command=lambda: add_share_files(),
        padx=12, pady=5, font=("微软雅黑", 9), parent_bg=CARD).pack(side="right", padx=(0, 8))
    tk.Label(share_fhead, text="共享文件", bg=CARD, fg=FG,
             font=("微软雅黑", 11, "bold")).pack(side="left")
    share_files_info = tk.StringVar(value="")
    tk.Label(share_fhead, textvariable=share_files_info, bg=CARD, fg=MUTED,
             font=("微软雅黑", 9)).pack(side="left", padx=(8, 0))

    share_tree_box = tk.Frame(share_files_card, bg=CARD)
    share_tree_box.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
    share_tree_box.rowconfigure(0, weight=1)
    share_tree_box.columnconfigure(0, weight=1)
    share_tree = ttk.Treeview(share_tree_box, columns=("name", "size", "time"),
                              show="headings", selectmode="extended", height=10)
    for _cid, _txt, _wd, _mw, _anc, _st in (
            ("name", "文件名", 340, 160, "w", True),
            ("size", "大小", 84, 64, "e", False),
            ("time", "修改时间", 136, 116, "center", False)):
        share_tree.heading(_cid, text=_txt)
        share_tree.column(_cid, width=_wd, minwidth=_mw, anchor=_anc, stretch=_st)
    share_tree.grid(row=0, column=0, sticky="nsew")
    share_sb = ttk.Scrollbar(share_tree_box, orient="vertical", command=share_tree.yview)
    share_sb.grid(row=0, column=1, sticky="ns")
    share_hsb = ttk.Scrollbar(share_tree_box, orient="horizontal", command=share_tree.xview)
    share_hsb.grid(row=1, column=0, sticky="ew")

    def _tree_xview(first, last):
        """列内容放得下就收起横向滚动条，放不下才出现"""
        share_hsb.set(first, last)
        try:
            need = not (float(first) <= 0.0 and float(last) >= 1.0)
            if need and not share_hsb.winfo_ismapped():
                share_hsb.grid(row=1, column=0, sticky="ew")
            elif not need and share_hsb.winfo_ismapped():
                share_hsb.grid_remove()
        except Exception:
            pass

    share_tree.configure(yscrollcommand=share_sb.set, xscrollcommand=_tree_xview)
    share_tree.bind("<Double-1>", lambda e: on_share_tree_double())

    def _tree_wheel(e):
        try:
            num = getattr(e, "num", None)
            if num == 4:
                share_tree.yview_scroll(-3, "units")
                return "break"
            if num == 5:
                share_tree.yview_scroll(3, "units")
                return "break"
            d = int(getattr(e, "delta", 0) or 0)
            if d:
                steps = int(round(-d / 120.0 * 3))
                share_tree.yview_scroll(steps if steps else (-1 if d > 0 else 1), "units")
                return "break"
        except Exception:
            pass
        return "break"

    for _w in (share_tree, share_tree_box):
        _w.bind("<MouseWheel>", _tree_wheel)
        _w.bind("<Button-4>", _tree_wheel)
        _w.bind("<Button-5>", _tree_wheel)

    share_empty = tk.Label(share_tree_box,
                           text="共享文件夹还是空的\n点右上角「+ 添加文件」，把要分享的文件放进来",
                           bg=CARD, fg=MUTED, font=("微软雅黑", 10), justify="center")

    share_tip_var = tk.StringVar(value="")
    share_tip_lbl = tk.Label(share_tab, textvariable=share_tip_var, bg=BG, fg=MUTED,
                             font=("微软雅黑", 9), anchor="w", justify="left",
                             wraplength=560)
    share_tip_lbl.grid(row=4, column=0, sticky="ew", pady=(4, 0))
    _wrap_to_width(share_tip_lbl)

    _share_rev_seen = [-1]
    _share_dev_inited = [False]
    _share_stat_text = [""]
    # 局域网设备扫描状态（后台线程写这里，界面定时器读）
    _share_scan = {"running": False, "devices": [], "done": 0, "total": 0,
                   "error": "", "finished": False}

    def refresh_share(force=False):
        """刷新文件列表 / 地址 / 状态（定时器只在文件列表或计数变化时才动手）"""
        _share_dev_ui()
        _update_share_set_bar()
        if not force and _share_rev_seen[0] == SHARE_REV[0] and _share_rev_seen[0] >= 0:
            with SHARE_STATS_LOCK:
                _st = dict(SHARE_STATS)
            _txt = L("下载 %d 次 · 上传 %d 次") % (_st.get("downloads", 0), _st.get("uploads", 0))
            if _txt != _share_stat_text[0]:
                _share_stat_text[0] = _txt
                share_stat_var.set(_txt)
            if share_running():
                _u = share_urls()[0]
                if share_url_var.get() != _u:
                    share_url_var.set(_u)
            return
        _share_rev_seen[0] = SHARE_REV[0]
        root_dir = share_dir()
        share_dir_var.set(str(root_dir))
        files = share_files(root_dir)
        sel = set(share_tree.selection())
        share_tree.delete(*share_tree.get_children())
        for it in files:
            share_tree.insert("", "end", iid=it["name"], values=(
                it["name"], _fmt_size(it["size"]),
                time.strftime("%Y-%m-%d %H:%M", time.localtime(it["mtime"]))))
        for iid in sel:
            if share_tree.exists(iid):
                share_tree.selection_add(iid)
        total = sum(int(it["size"]) for it in files)
        if files:
            share_files_info.set(L("共 %d 个 · %s") % (len(files), _fmt_size(total)))
            share_empty.place_forget()
        else:
            share_files_info.set(L("暂无文件"))
            share_empty.place(relx=0.5, rely=0.56, anchor="center")
        if share_running():
            urls = share_urls()
            share_url_var.set(urls[0])
            if len(urls) > 1:
                share_alt_var.set(L("其它网卡地址：") + "   ".join(urls[1:]))
                share_alt_lbl.grid()
            else:
                share_alt_var.set("")
                share_alt_lbl.grid_remove()
            try:
                port_now = int(SHARE_SERVER.server_address[1])
            except Exception:
                port_now = share_port()
            share_state_var.set(L("● 共享服务运行中  ·  端口 %d") % port_now)
            share_state_lbl.configure(fg=GREEN)
        else:
            share_url_var.set(L("未开启 · 打开开关后这里显示访问地址"))
            share_alt_var.set("")
            share_alt_lbl.grid_remove()
            share_state_var.set(L("○ 共享服务已停止"))
            share_state_lbl.configure(fg=MUTED)
        with SHARE_STATS_LOCK:
            st = dict(SHARE_STATS)
        _txt = L("下载 %d 次 · 上传 %d 次") % (st.get("downloads", 0), st.get("uploads", 0))
        _share_stat_text[0] = _txt
        share_stat_var.set(_txt)
        _locked_ip = share_device_ip()
        if bool(share_cfg().get("allow_upload")):
            parts = [L("上传已开启（仅锁定的设备可传回文件）") if _locked_ip
                     else L("上传已开启（同一 Wi‑Fi 下知道地址的人都能传文件进来）")]
        else:
            parts = [L("上传已关闭（设备只能下载）")]
        if _locked_ip:
            parts.append(L("已锁定到「%s」%s（其他设备访问会被拒绝）")
                         % (share_device_name(), _locked_ip))
            if str(share_cfg().get("pin") or "").strip():
                parts.append(L("锁定生效时口令不参与校验（锁定设备免口令）"))
        elif str(share_cfg().get("pin") or "").strip():
            parts.append(L("访问口令：已设置"))
        else:
            parts.append(L("不需要口令：同一 Wi‑Fi 下打开地址即可直接下载"))
        share_tip_var.set("  ·  ".join(parts))

    def on_share_toggle():
        want = bool(share_en_var.get())
        sc = share_cfg()
        if want:
            # 端口输入框里刚改完还没点「应用」就直接开开关：先按输入框的值生效
            try:
                typed = int(share_port_var.get().strip())
                if 1024 <= typed <= 65535 and typed != share_port():
                    sc["port"] = typed
            except Exception:
                main_port = share_port()
                share_port_var.set(str(main_port))
            ok, err = start_share_server()
            if not ok:
                sc["enabled"] = False
                share_en_var.set(False)
                save_rules_quiet()
                log("局域网共享启动失败：%s" % err, "警告")
                messagebox.showwarning(
                    "启动失败",
                    "局域网共享没能启动：%s\n\n换个端口再试，或检查该端口是否被别的程序占用。" % err)
                refresh_share(force=True)
                return
            sc["enabled"] = True
            save_rules_quiet()
            log("局域网共享已开启：%s（共享文件夹：%s）" % (share_urls()[0], share_dir()), "自动")
        else:
            stop_share_server()
            sc["enabled"] = False
            save_rules_quiet()
            log("局域网共享已关闭", "自动")
        refresh_share(force=True)

    def apply_share_port():
        raw = share_port_var.get().strip()
        try:
            p = int(raw)
            if not (1024 <= p <= 65535):
                raise ValueError
        except Exception:
            messagebox.showinfo("端口无效", "请输入 1024 ~ 65535 之间的端口号，例如 8666。")
            share_port_var.set(str(share_port()))
            return
        old = share_port()
        if p == old:
            return
        sc = share_cfg()
        was_running = share_running()
        if was_running:
            stop_share_server()
        sc["port"] = p
        if was_running:
            ok, err = start_share_server()
            if not ok:
                sc["port"] = old
                ok2, _err2 = start_share_server(old)
                if not ok2:
                    sc["enabled"] = False
                    share_en_var.set(False)
                save_rules_quiet()
                log("局域网共享端口修改失败：%s" % err, "警告")
                messagebox.showwarning(
                    "端口修改失败",
                    "端口 %d 无法使用：%s\n已%s。" % (
                        p, err, ("切回原端口 %d" % old) if ok2 else "停止共享服务"))
                refresh_share(force=True)
                return
        save_rules_quiet()
        log("局域网共享端口已改为 %d" % p, "自动")
        refresh_share(force=True)

    def on_share_upload():
        sc = share_cfg()
        sc["allow_upload"] = bool(share_up_var.get())
        save_rules_quiet()
        log("局域网共享：%s" % ("已允许局域网设备上传文件"
                              if sc["allow_upload"] else "已关闭上传（只允许下载）"), "自动")
        refresh_share(force=True)

    def save_share_pin():
        sc = share_cfg()
        raw = share_pin_var.get().strip()
        if raw and not (4 <= len(raw) <= 32):
            messagebox.showinfo("口令长度不对", "访问口令请设置 4 ~ 32 位；留空表示不设口令。")
            return
        if raw == str(sc.get("pin") or ""):
            return
        sc["pin"] = raw
        save_rules_quiet()
        log("局域网共享访问口令已%s" % ("设置（新设备访问需输入口令）" if raw else "清除"), "自动")
        refresh_share(force=True)

    def choose_share_folder():
        from tkinter import filedialog
        picked = filedialog.askdirectory(title="选择共享文件夹", initialdir=str(share_dir()),
                                         parent=root)
        if not picked:
            return
        share_cfg()["dir"] = picked
        save_rules_quiet()
        log("局域网共享文件夹已切换为：%s" % picked, "自动")
        refresh_share(force=True)

    def open_share_folder():
        d = share_dir()
        try:
            if IS_WIN:
                os.startfile(str(d))
            else:
                import webbrowser
                webbrowser.open(d.as_uri())
        except Exception as e:
            log("打开共享文件夹失败：%s" % e, "警告")

    def copy_share_url():
        if not share_running():
            messagebox.showinfo("提示", "共享服务还没开启，先打开上面的开关。")
            return
        url = share_urls()[0]
        try:
            root.clipboard_clear()
            root.clipboard_append(url)
            root.update_idletasks()
            share_url_lbl.configure(fg=GREEN)
            root.after(900, lambda: share_url_lbl.configure(fg=ACCENT))
            log("已复制局域网共享地址：%s" % url, "自动")
        except Exception as e:
            log("复制地址失败：%s" % e, "警告")

    def open_share_page():
        if not share_running():
            messagebox.showinfo("提示", "共享服务还没开启，先打开上面的开关。")
            return
        import webbrowser
        webbrowser.open(share_urls()[0])

    def add_share_files():
        from tkinter import filedialog
        paths = filedialog.askopenfilenames(title="选择要分享的文件", parent=root)
        if not paths:
            return
        d = share_dir()
        done, failed = 0, []
        for src in paths:
            try:
                target = _share_unique_path(d, Path(src).name)
                shutil.copy2(str(src), str(target))
                done += 1
            except Exception as e:
                failed.append("%s（%s）" % (os.path.basename(src), e))
        if done:
            SHARE_REV[0] += 1
            log("已添加 %d 个文件到共享文件夹" % done, "自动")
        if failed:
            messagebox.showwarning("部分文件未添加", "\n".join(failed[:6]))
        refresh_share(force=True)

    def delete_share_selected():
        sel = share_tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先在列表里选中要移除的文件。")
            return
        if not messagebox.askyesno(
                "移除共享文件",
                "将从共享文件夹中删除这 %d 个文件（本机磁盘上的文件也会一起删掉）。\n\n确定吗？" % len(sel)):
            return
        d = share_dir()
        root_resolved = d.resolve()
        n, failed = 0, []
        for name in sel:
            try:
                p = (d / name).resolve()
                if p.parent == root_resolved and p.is_file():
                    p.unlink()
                    n += 1
            except Exception as e:
                failed.append("%s（%s）" % (name, e))
        if n:
            SHARE_REV[0] += 1
            log("已从共享文件夹删除 %d 个文件" % n, "自动")
        if failed:
            messagebox.showwarning("部分文件未删除", "\n".join(failed[:6]))
        refresh_share(force=True)

    def open_share_selected_location():
        sel = share_tree.selection()
        if not sel:
            return
        _open_in_explorer(share_dir() / sel[0])

    # ---------- 分享对象：锁定 / 扫描 / APK 推送安装 ----------
    def _share_btn_text(b, text):
        try:
            b._zh = text
            b._text = L(text)
            b.retranslate()
        except Exception:
            pass

    def _share_dev_ui():
        ip = share_device_ip()
        if not _share_dev_inited[0]:
            _share_dev_inited[0] = True
            # 已锁定时「分享对象」默认收起，把高度留给文件列表；未锁定则展开方便扫描/锁定
            _set_share_dev_open(not ip)
        else:
            share_dev_tog_var.set(("▾ " if share_dev_open[0] else "▸ ") + L("分享对象"))
        if ip:
            share_dev_state_var.set(L("● 已锁定：%s  ·  %s") % (share_device_name(), ip))
            share_dev_state_lbl.configure(fg=GREEN)
            share_dev_tip_var.set(
                L("仅这台设备能访问（免口令）；选中文件（或双击 APK）点「推送到锁定设备」："
                  "APK 直接安装，其他文件进手机「下载」目录。"))
        else:
            share_dev_state_var.set(L("○ 未锁定 · 同一 Wi‑Fi 下所有设备打开地址都能直接访问"))
            share_dev_state_lbl.configure(fg=MUTED)
            share_dev_tip_var.set(
                L("点「扫描局域网设备」从列表里选中即可锁定（也可以直接填 IP 和名称），"
                  "锁定后只有它能访问、APK 可直接推送安装。"))

    def _apply_scan_state():
        st = _share_scan
        if st["running"]:
            _share_btn_text(share_scan_btn,
                            L("正在扫描… %d/%d") % (st["done"], max(st["total"], 1)))
            return
        if not st.get("finished"):
            return
        st["finished"] = False
        _share_btn_text(share_scan_btn, "扫描局域网设备")
        devs = st.get("devices") or []
        if st.get("error"):
            log("局域网设备扫描失败：%s" % st["error"], "警告")
        labels = [share_scan_label(d) for d in devs]
        share_pick_combo["values"] = labels
        if labels:
            share_pick_var.set(L("选择一台设备（共 %d 台）") % len(labels))
        else:
            share_pick_var.set(L("没有发现设备 · 可直接填写 IP 和名称"))
        if devs:
            log("局域网设备扫描完成：发现 %d 台设备" % len(devs), "自动")
            nameless = sum(1 for x in devs if not x.get("name") and not x.get("brand")
                           and not x.get("kind"))
            if nameless:
                log("有 %d 台设备读不到名字（多为开了随机 MAC 的手机）：用手机自带浏览器或微信"
                    "打开一次分享页，之后扫描就会显示型号" % nameless, "自动")
            # 还没锁定的话，先把最像手机的那台填进输入框（点锁定按钮即可生效）
            cur = share_ip_var.get().strip()
            if not share_device_ip() and not any(x["ip"] == cur for x in devs):
                pick = next((x for x in devs if x.get("kind") == "android"), devs[0])
                share_ip_var.set(pick["ip"])
                share_name_var.set(pick.get("name") or share_device_label(
                    "", pick.get("brand"), pick.get("kind"), pick["ip"]))

    def on_share_pick():
        idx = share_pick_combo.current()
        devs = _share_scan.get("devices") or []
        if not (0 <= idx < len(devs)):
            return
        d = devs[idx]
        ip = d["ip"]
        real = d.get("name") or ""
        brand, kind = d.get("brand") or "", d.get("kind") or ""
        share_ip_var.set(ip)
        share_name_var.set(real or share_device_label("", brand, kind, ip))
        prev = share_device()
        keep_port = prev.get("adb_port") if (prev.get("locked") and prev.get("ip") == ip) else 0
        try:
            set_share_lock(ip, real, keep_port, brand=brand, kind=kind)
        except Exception as e:
            log("锁定失败：%s" % e, "警告")
            return
        save_rules_quiet()
        log("已锁定分享对象：%s（%s）" % (share_device_name(), ip), "自动")
        refresh_share(force=True)

    def scan_lan_clicked():
        if _share_scan["running"]:
            return
        _share_scan.update({"running": True, "devices": [], "done": 0, "total": 0,
                            "error": "", "finished": False})
        _share_btn_text(share_scan_btn, "正在扫描… 0/0")
        log("正在扫描局域网设备（约几秒）…", "自动")

        def work():
            try:
                devs = discover_lan_devices(
                    progress=lambda d, t: _share_scan.update({"done": d, "total": t}))
                _share_scan["devices"] = devs
            except Exception as e:
                _share_scan["error"] = str(e)
            finally:
                _share_scan["finished"] = True
                _share_scan["running"] = False

        threading.Thread(target=work, name="share-lan-scan", daemon=True).start()

    def lock_share_clicked():
        ip = share_ip_var.get().strip()
        if not ip:
            messagebox.showinfo("还没填 IP",
                                "请填写要锁定的设备 IP（例如 192.168.1.23），\n"
                                "或点「扫描局域网设备」从列表里选一台。")
            return
        name = share_name_var.get().strip()
        brand, kind = "", ""
        for d in (_share_scan.get("devices") or []):
            if d.get("ip") == ip:
                brand, kind = d.get("brand") or "", d.get("kind") or ""
                # 输入框里只是自动展示名（如「小米设备」）时不写死成 name，等设备打开网页再用型号升级
                auto = share_device_label("", brand, kind, ip)
                if (brand or kind) and (not name or name == auto):
                    name = ""
                break
        try:
            set_share_lock(ip, name, brand=brand, kind=kind)
        except Exception as e:
            messagebox.showinfo("IP 地址不对", str(e))
            return
        save_rules_quiet()
        log("分享对象已锁定：%s（%s）" % (share_device_name(), ip), "自动")
        refresh_share(force=True)

    def unlock_share_clicked():
        if not share_device_ip():
            return
        nm = share_device_name()
        clear_share_lock()
        save_rules_quiet()
        log("已解除分享对象锁定（原设备：%s）" % nm, "自动")
        refresh_share(force=True)

    def on_share_tree_double():
        sel = share_tree.selection()
        if sel and share_device_ip() and sel[0].lower().endswith(".apk"):
            push_file_clicked()
            return
        open_share_selected_location()

    def push_file_clicked():
        ip = share_device_ip()
        if not ip:
            messagebox.showinfo(
                "先锁定设备",
                "先在「分享对象」里选择或填写一台设备并锁定，再把文件推送到它上面：\n"
                "· APK → 直接安装\n"
                "· 其他文件 → 放进手机的「下载」文件夹")
            return
        sel = list(share_tree.selection())
        if sel:
            pick_name = next((n for n in sel if n.lower().endswith(".apk")), sel[0])
            src_path = share_dir() / pick_name
        else:
            from tkinter import filedialog
            picked = filedialog.askopenfilename(
                title="选择要推送到设备的文件", parent=root, initialdir=str(share_dir()),
                filetypes=[("APK 安装包", "*.apk"), ("所有文件", "*.*")])
            if not picked:
                return
            src_path = Path(picked)
        if not src_path.is_file():
            messagebox.showinfo("找不到文件", "文件不存在：\n%s" % src_path)
            return
        if not adb_path():
            messagebox.showwarning(
                "没有找到 adb",
                "直接推送需要 adb（Android platform-tools，需加入 PATH）。\n\n"
                "没有 adb 也可以：让锁定的设备在浏览器打开分享地址，\n"
                "APK 点右侧「安装」按钮，其他文件点一下下载即可。")
            return
        open_send_dialog(src_path)

    def open_send_dialog(src_path):
        """推送 / 安装对话框：
        · APK 可选「安装到手机」或「只发送到手机」（进「下载」目录）；
        · 连接 / 配对全自动：自动发现手机无线调试端口，没配对过才要填一次 6 位配对码。"""
        ip = share_device_ip()
        dev_name = share_device_name()
        is_apk = src_path.name.lower().endswith(".apk")
        dlg = tk.Toplevel(root)
        dlg.title(L("安装 APK 到「%s」") % dev_name if is_apk
                  else L("发送文件到「%s」") % dev_name)
        dlg.configure(bg=BG)
        dlg.transient(root)
        dlg.resizable(False, False)
        try:
            dlg.attributes("-topmost", True)
        except Exception:
            pass

        def alive():
            try:
                return bool(dlg.winfo_exists())
            except Exception:
                return False

        head_txt = (L("把 %s 发到 %s（%s）") % (src_path.name, dev_name, ip) if is_apk
                    else L("把 %s 发送到 %s（%s）的「下载」文件夹") % (src_path.name, dev_name, ip))
        tk.Label(dlg, text=head_txt, bg=BG, fg=FG, font=("微软雅黑", 11, "bold"),
                 wraplength=600, justify="left").pack(anchor="w", padx=20, pady=(16, 3))
        state_var = tk.StringVar(
            value=(L("安装到手机，还是只发送到手机？选一个就行") if is_apk
                   else L("正在自动查找手机并连接…")))
        state_lbl = tk.Label(dlg, textvariable=state_var, bg=BG, fg=ACCENT, wraplength=600,
                             justify="left", font=("微软雅黑", 10, "bold"))
        state_lbl.pack(anchor="w", padx=20, pady=(0, 0))

        logbox = tk.Text(dlg, height=5, width=72, bg="#0d1a2c", fg=FG, font=("Consolas", 9),
                         relief="flat", bd=0, padx=10, pady=7, wrap="word",
                         highlightthickness=1, highlightbackground="#22324d")
        logbox.configure(state="disabled")

        # —— 首次配对：只在自动连接失败时出现；配对端口自动找，用户只填手机上的 6 位码 ——
        pair_box = tk.Frame(dlg, bg=CARD, highlightthickness=1, highlightbackground="#22324d")
        tk.Label(pair_box,
                 text=L("还没配对过：手机「开发者选项 → 无线调试 → 使用配对码配对设备」"),
                 bg=CARD, fg=FG, font=("微软雅黑", 9, "bold")).pack(anchor="w", padx=12, pady=(9, 4))
        pair_row = tk.Frame(pair_box, bg=CARD)
        pair_row.pack(anchor="w", padx=12, pady=(0, 8))
        tk.Label(pair_row, text=L("6 位配对码"), bg=CARD, fg=MUTED,
                 font=("微软雅黑", 9)).pack(side="left")
        pair_code_var = tk.StringVar(value="")
        code_entry = ttk.Entry(pair_row, textvariable=pair_code_var, width=10)
        code_entry.pack(side="left", padx=(6, 10))
        btn(pair_row, "配对并继续", kind="accent", command=lambda: do_pair_continue(),
            padx=14, pady=6, font=("微软雅黑", 9, "bold"), parent_bg=CARD).pack(side="left")
        adv_link = tk.Label(pair_row, text=L("手动填端口"), bg=CARD, fg=MUTED,
                            font=("微软雅黑", 8), cursor="hand2")
        adv_link.pack(side="left", padx=(12, 0))
        adv_row = tk.Frame(pair_box, bg=CARD)
        tk.Label(adv_row, text=L("配对端口"), bg=CARD, fg=MUTED,
                 font=("微软雅黑", 9)).pack(side="left")
        pair_port_var = tk.StringVar(value="")
        ttk.Entry(adv_row, textvariable=pair_port_var, width=7).pack(side="left", padx=(6, 12))
        tk.Label(adv_row, text=L("连接端口"), bg=CARD, fg=MUTED,
                 font=("微软雅黑", 9)).pack(side="left")
        port_var = tk.StringVar(value="")
        ttk.Entry(adv_row, textvariable=port_var, width=7).pack(side="left", padx=(6, 0))
        adv_shown = [False]

        bottom = tk.Frame(dlg, bg=BG)
        bottom.pack(fill="x", padx=20, pady=(10, 14))
        btn(bottom, "关闭", command=dlg.destroy, padx=14, pady=9,
            font=("微软雅黑", 10)).pack(side="right")
        if is_apk:
            btn(bottom, "只发送到手机", command=lambda: choose_action("send"),
                padx=14, pady=9, font=("微软雅黑", 10)).pack(side="right", padx=(0, 8))
            btn(bottom, "安装到手机", kind="accent", command=lambda: choose_action("install"),
                padx=16, pady=9, font=("微软雅黑", 10, "bold")).pack(side="right", padx=(0, 8))
        else:
            btn(bottom, "发送到手机", kind="accent", command=lambda: choose_action("send"),
                padx=16, pady=9, font=("微软雅黑", 10, "bold")).pack(side="right", padx=(0, 8))

        q = queue.Queue()
        busy = [False]
        action = [None]          # 当前选择的操作：install / send
        action_done = [False]

        def pump():
            try:
                if not dlg.winfo_exists():
                    return
            except Exception:
                return
            try:
                while True:
                    fn = q.get_nowait()
                    try:
                        fn()
                    except Exception as e:
                        log("推送对话框回调出错：%s" % e, "警告")
            except queue.Empty:
                pass
            try:
                dlg.after(100, pump)
            except Exception:
                pass

        def dlog(msg):
            def _do():
                if not alive():
                    return
                logbox.configure(state="normal")
                logbox.insert("end", time.strftime("%H:%M:%S  ") + str(msg) + "\n")
                logbox.see("end")
                logbox.configure(state="disabled")
            q.put(_do)

        def set_state(text, color=ACCENT):
            def _do():
                if not alive():
                    return
                state_var.set(text)
                state_lbl.configure(fg=color)
            q.put(_do)

        def recenter():
            try:
                dlg.update_idletasks()
                h = dlg.winfo_reqheight()
                dlg.geometry("+%d+%d" % (
                    root.winfo_rootx() + max(0, (root.winfo_width() - 640) // 2),
                    root.winfo_rooty() + max(0, (root.winfo_height() - h) // 2)))
            except Exception:
                pass

        def show_log():
            def _do():
                if alive() and not logbox.winfo_ismapped():
                    logbox.pack(fill="both", expand=True, padx=20, pady=(10, 0), before=bottom)
                    recenter()
            q.put(_do)

        def show_pair():
            def _do():
                if not alive():
                    return
                if not logbox.winfo_ismapped():
                    logbox.pack(fill="both", expand=True, padx=20, pady=(10, 0), before=bottom)
                if not pair_box.winfo_ismapped():
                    pair_box.pack(fill="x", padx=20, pady=(10, 0), before=bottom)
                try:
                    code_entry.focus_set()
                except Exception:
                    pass
                recenter()
            q.put(_do)

        def hide_pair():
            def _do():
                if alive():
                    pair_box.pack_forget()
                    recenter()
            q.put(_do)

        def auto_close():
            def _do():
                if alive():
                    try:
                        dlg.after(1800, dlg.destroy)
                    except Exception:
                        pass
            q.put(_do)

        def toggle_adv(_e=None):
            adv_shown[0] = not adv_shown[0]
            if adv_shown[0]:
                adv_row.pack(anchor="w", padx=12, pady=(0, 9))
                adv_link.configure(fg=ACCENT)
            else:
                adv_row.pack_forget()
                adv_link.configure(fg=MUTED)
            recenter()

        adv_link.bind("<Button-1>", toggle_adv)

        def ui_ports():
            """界面上「手动填端口」填的连接端口 + 上次成功的 + 5555（主线程里调用）"""
            ports = []
            try:
                p = int(port_var.get().strip())
                if 1 <= p <= 65535:
                    ports.append(p)
            except Exception:
                pass
            for p in _adb_candidate_ports():
                if p not in ports:
                    ports.append(p)
            return ports

        def transfer(addr, act):
            """已连上设备后执行安装 / 推送（后台线程里调用）"""
            do_install = is_apk and act == "install"
            set_state((L("正在安装 %s …") if do_install else L("正在发送 %s …")) % src_path.name,
                      ACCENT)
            try:
                p = int(addr.rsplit(":", 1)[1]) if addr.count(":") == 1 else None
            except Exception:
                p = None
            if do_install:
                ok, msg = adb_install_apk(src_path, ip, port=p)
            else:
                ok, msg = adb_push_file(src_path, ip, port=p)
            dlog(msg)
            if ok:
                if do_install:
                    set_state(L("安装成功 ✓"), GREEN)
                    log(L("APK 已推送到 %s（%s）：%s") % (dev_name, ip, src_path.name), "自动")
                else:
                    set_state(L("已发送到手机 ✓") if is_apk else L("发送成功 ✓"), GREEN)
                    log(L("文件已推送到 %s（%s）：%s") % (dev_name, ip, src_path.name), "自动")
                action_done[0] = True
                auto_close()
                return True
            set_state(L("安装失败") if do_install else L("发送失败"), RED)
            log((L("APK 推送安装失败：%s") if do_install else L("文件推送失败：%s"))
                % (msg.splitlines()[0] if msg else ""), "警告")
            return False

        def after_connected(addr):
            dlog(L("已连接：%s") % addr)
            transfer(addr, action[0] or ("install" if is_apk else "send"))

        def start_flow(act):
            """选好操作后：自动连手机（已配对直接连，没配对露出 6 位配对码）+ 执行操作"""
            if action_done[0]:
                return
            action[0] = act
            if busy[0]:
                return          # 正在连接：action 已记下，连上后按它执行
            busy[0] = True
            hide_pair()
            show_log()
            set_state(L("正在自动查找手机并连接…"), ACCENT)
            ports_ui = ui_ports()

            def work():
                try:
                    # 1) 已连着：直接干
                    addr, st = _adb_match_device(adb_connected_devices(), ip)
                    if addr and st == "device":
                        after_connected(addr)
                        return
                    # 2) 自动发现手机当前的无线调试端口并连接
                    disc = _adb_discover_ports(ip, use_adb=bool(adb_path()))
                    ports = list(disc.get("connect", []))
                    for p in ports_ui:
                        if p not in ports:
                            ports.append(p)
                    if disc.get("connect"):
                        dlog(L("发现无线调试端口：%s")
                             % ", ".join(str(x) for x in disc["connect"]))
                    addr, err = _adb_ensure_device(ip, ports, timeout=10, auto=False)
                    if addr:
                        hide_pair()
                        after_connected(addr)
                        return
                    if err and err.startswith("设备未授权"):
                        set_state(L("设备未授权：请在手机上点「允许」，再点一次按钮"), AMBER)
                        return
                    # 3) 没连上 → 十有八九是还没配对：露出配对码输入
                    if disc.get("pair"):
                        dlog(L("发现配对端口：%s（手机配对弹窗开着）")
                             % ", ".join(str(x) for x in disc["pair"]))
                    set_state(L("手机还没和电脑配对过：在手机上点「使用配对码配对设备」，"
                                "把弹窗里的 6 位配对码填进来"), AMBER)
                    show_pair()
                finally:
                    busy[0] = False

            threading.Thread(target=work, daemon=True).start()

        def choose_action(act):
            start_flow(act)

        def do_pair_continue():
            if busy[0] or action_done[0]:
                return
            code = pair_code_var.get().strip()
            if not code:
                set_state(L("请填写手机上显示的 6 位配对码"), AMBER)
                try:
                    code_entry.focus_set()
                except Exception:
                    pass
                return
            pp = pair_port_var.get().strip() if adv_shown[0] else ""
            ports_ui = ui_ports()
            busy[0] = True
            hide_pair()
            set_state(L("正在配对…"), ACCENT)

            def work():
                try:
                    ok, out = adb_pair_auto(ip, code, pair_port=pp or None)
                    if out:
                        dlog(out.splitlines()[0])
                    if not ok:
                        set_state(L("配对失败：") + (out.splitlines()[0] if out else L("请检查配对码")),
                                  RED)
                        show_pair()
                        return
                    log("ADB 配对成功：%s（%s）" % (ip, dev_name), "自动")
                    set_state(L("配对成功 ✓ 正在连接…"), GREEN)
                    # 配对后重新发现连接端口（弹窗关闭后广播会刷新）
                    disc = _adb_discover_ports(ip, use_adb=bool(adb_path()))
                    ports = list(disc.get("connect", []))
                    for p in ports_ui:
                        if p not in ports:
                            ports.append(p)
                    addr, err = _adb_ensure_device(ip, ports, timeout=10, auto=False)
                    if not addr:
                        disc = _adb_discover_ports(ip, use_adb=bool(adb_path()))
                        ports2 = list(disc.get("connect", []))
                        for p in ports:
                            if p not in ports2:
                                ports2.append(p)
                        addr, err = _adb_ensure_device(ip, ports2, timeout=10, auto=False)
                    if not addr:
                        if err:
                            dlog(err.splitlines()[0])
                        set_state(L("配对成功，但连接失败：确认手机「无线调试」还开着，再点一次操作按钮"),
                                  AMBER)
                        return
                    after_connected(addr)
                finally:
                    busy[0] = False

            threading.Thread(target=work, daemon=True).start()

        code_entry.bind("<Return>", lambda e: do_pair_continue())
        pump()
        dlg.update_idletasks()
        recenter()
        if not is_apk:
            dlg.after(30, lambda: start_flow("send"))

    def share_cfg_ui_sync():
        """配置被整体替换（导入 / 恢复出厂）后，把共享页同步成新配置并启停服务"""
        sc = share_cfg()
        want = bool(sc.get("enabled"))
        if want and not share_running():
            ok, _err = start_share_server()
            if not ok:
                want = False
        elif not want and share_running():
            stop_share_server()
        sc["enabled"] = want
        share_en_var.set(want)
        share_up_var.set(bool(sc.get("allow_upload")))
        share_pin_var.set(str(sc.get("pin") or ""))
        share_port_var.set(str(share_port()))
        share_ip_var.set(str(share_device().get("ip") or ""))
        share_name_var.set(share_device_name() if share_device_ip()
                           else str(share_device().get("name") or ""))
        refresh_share(force=True)

    share_pin_entry.bind("<Return>", lambda e: save_share_pin())
    share_pin_entry.bind("<FocusOut>", lambda e: save_share_pin())
    share_port_entry.bind("<Return>", lambda e: apply_share_port())

    def _share_tick():
        try:
            _apply_scan_state()
            refresh_share()
        except Exception:
            pass
        try:
            root.after(1200, _share_tick)
        except Exception:
            pass

    # 初始化显示：恢复上次的开关状态（实际服务在 main 里已按配置启动）
    share_en_var.set(bool(share_cfg().get("enabled")) and share_running())
    share_up_var.set(bool(share_cfg().get("allow_upload")))
    share_pin_var.set(str(share_cfg().get("pin") or ""))
    share_ip_var.set(str(share_device().get("ip") or ""))
    share_name_var.set(share_device_name() if share_device_ip()
                       else str(share_device().get("name") or ""))
    refresh_share(force=True)
    root.after(1200, _share_tick)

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
            share_cfg_ui_sync()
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
            stop_share_server()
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

    def show_window():
        """从托盘 / 隐藏 / 最小化状态把面板显示到前台"""
        try:
            root.deiconify()
            try:
                root.state("normal")
            except Exception:
                pass
            root.lift()
            try:
                root.attributes("-topmost", True)
                root.after(150, lambda: root.attributes("-topmost", False))
            except Exception:
                pass
            root.focus_force()
        except Exception:
            pass
        if status_key.get("s") == "● 后台运行中（托盘可唤醒）":
            if TAKEN["on"]:
                set_status("● 系统接管中")
            else:
                set_status("● 系统代理已恢复（程序仍在运行）")

    def on_close():
        if TRAY is None or not getattr(TRAY, "added", False):
            # 托盘不可用（创建失败 / 任务栏还没就绪）：最小化到任务栏，绝不把窗口藏到找不回来
            try:
                root.iconify()
            except Exception:
                pass
            set_status("● 已最小化到任务栏（托盘不可用）")
            return
        root.withdraw()
        set_status("● 后台运行中（托盘可唤醒）")

    def popup_menu(h):
        """托盘右键菜单（主线程执行）"""
        try:
            user32.SetForegroundWindow.argtypes = [wintypes.HWND]
            user32.SetForegroundWindow(h)
        except Exception:
            pass
        menu = user32.CreatePopupMenu()
        user32.AppendMenuW(menu, 0, 1, L("显示面板"))
        user32.AppendMenuW(menu, 0, 3, L("恢复系统代理"))
        user32.AppendMenuW(menu, 0, 4, L("重新接管"))
        user32.AppendMenuW(menu, 0, 2, L("退出程序"))
        pt = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        cmd = user32.TrackPopupMenu(menu, 0x0100, pt.x, pt.y, 0, h, None)
        user32.DestroyMenu(menu)
        if cmd == 1:
            root.after(0, show_window)
        elif cmd == 2:
            root.after(0, do_exit)
        elif cmd == 3:
            root.after(0, do_restore_proxy)
        elif cmd == 4:
            root.after(0, do_takeover)

    # 窗口过程 / 托盘回调里绝不能直接调 Tk API（root.after 等）：在较新的 Python 上会触发
    # "PyEval_RestoreThread: the function must be called with the GIL held" 直接崩溃。
    # 回调只往这个队列里塞事件，由主线程定时轮询处理。
    tray_events = []

    def _drain_tray_events():
        try:
            while tray_events:
                ev = tray_events.pop(0)
                try:
                    if ev == "show":
                        show_window()
                    elif ev == "popup":
                        popup_menu(int(root.frame(), 16))
                    elif ev == "readd":
                        if TRAY is not None:
                            TRAY.readd()
                except Exception:
                    pass
        except Exception:
            pass
        try:
            root.after(120, _drain_tray_events)
        except Exception:
            pass

    root.update_idletasks()
    try:
        hwnd = int(root.frame(), 16)
        if IS_WIN:
            WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND,
                                         wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
            user32.CallWindowProcW.argtypes = [WNDPROC, wintypes.HWND, wintypes.UINT,
                                               wintypes.WPARAM, wintypes.LPARAM]
            user32.CallWindowProcW.restype = ctypes.c_ssize_t
            # 64 位下不声明参数 / 返回值类型，指针会被截断：SetWindowLongPtrW 传指针直接抛
            # OverflowError（以前被 except 吞掉 → 窗口过程没换成、TRAY=None → 关窗后既没
            # 托盘图标也唤不回来）。32 位系统没有 SetWindowLongPtrW，改用 SetWindowLongW。
            set_long = user32.SetWindowLongPtrW if sys.maxsize > 2 ** 32 else user32.SetWindowLongW
            set_long.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
            set_long.restype = ctypes.c_void_p
            wake_msg = _wake_message_id()
            taskbar_msg = _register_window_message("TaskbarCreated")
            old_proc = [None]

            def wndproc(h, msg, wparam, lparam):
                try:
                    if msg == TRAY_CALLBACK_MSG:  # 托盘回调
                        event = lparam & 0xFFFF
                        if event in (0x0202, 0x0203):  # 左键单击 / 双击
                            tray_events.append("show")
                        elif event == 0x0205:  # 右键
                            tray_events.append("popup")
                        return 0
                    if wake_msg and msg == wake_msg:
                        # 用户再次双击 exe 启动时，已有实例收到这条消息把窗口亮出来
                        tray_events.append("show")
                        return 0
                    if taskbar_msg and msg == taskbar_msg:
                        # 资源管理器重启后托盘图标会消失，重新挂上
                        tray_events.append("readd")
                        return 0
                except Exception:
                    pass
                if old_proc[0] is not None:
                    return user32.CallWindowProcW(old_proc[0], h, msg, wparam, lparam)
                return 0

            wndproc_ref = WNDPROC(wndproc)
            root._wndproc_ref = wndproc_ref
            prev = set_long(hwnd, -4, ctypes.cast(wndproc_ref, ctypes.c_void_p))
            if prev:
                old_proc[0] = WNDPROC(prev)
        TRAY = TrayIcon(hwnd, find_icon() or (CORE_DIR / ICON_NAME),
                        show_window, do_exit, root=root)
    except Exception as e:
        TRAY = None
        log("托盘初始化失败：%s" % e, "警告")
    root.after(120, _drain_tray_events)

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
            refresh_share(force=True)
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
        # 已有实例在跑，最常见的情况是它藏在后台（关窗后隐藏 / 开机自启 --tray），用户再点
        # exe 以为没启动。这里绝不静默退出：让已有实例把窗口亮出来；旧版本没有唤醒通道，
        # 就明确提示用户怎么处理，而不是让新进程悄悄消失、旧进程继续当看不见的幽灵。
        note = "本次启动已取消"
        if "--tray" not in sys.argv[1:]:
            owner_pid = _read_instance_pid()
            if owner_pid and _pid_alive(owner_pid):
                if wake_existing_instance():
                    note = "已通知它显示窗口"
            else:
                # 旧版本没有窗口唤醒通道（也不写 PID 文件）：明确告诉用户怎么处理
                _show_startup_message(
                    "检测到已有 SmartRoute 在后台运行，但无法把它的窗口叫出来。\n\n"
                    "如果屏幕上没有看到它的窗口，说明那是升级前的旧版本（关窗隐藏后没有托盘图标可唤醒）。\n"
                    "请按 Ctrl+Shift+Esc 打开任务管理器 → 找到 SmartRoute → 结束任务，然后重新打开本程序。\n\n"
                    "结束旧进程不影响配置，新版本启动后会自动重新接管系统代理。",
                    title="SmartRoute 已在运行",
                )
        print("SmartRoute 已在运行，%s。" % note)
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

    # 局域网文件共享：上次开着就自动恢复（端口被占用只记日志，不影响启动）
    if share_cfg().get("enabled"):
        _ok_share, _err_share = start_share_server()
        if _ok_share:
            log("局域网文件共享已恢复：%s" % share_urls()[0], "自动")
        else:
            log("局域网文件共享启动失败：%s" % _err_share, "警告")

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
        if TRAY is not None:
            # 先藏起来由托盘接管；TrayIcon 注册失败会自动重试，重试耗尽会把窗口显示出来兜底
            root.withdraw()
        else:
            log("托盘初始化失败，开机自启改为直接显示主窗口", "警告")
    root.mainloop()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        log("程序异常：\n" + traceback.format_exc(), "错误")
        raise
