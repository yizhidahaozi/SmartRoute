# -*- coding: utf-8 -*-
"""SmartRoute 自测：不启动 GUI / 不开端口，只测纯逻辑。

用法：  python tests.py
"""
import base64
import json
import socket
import struct
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

# 英文系统 / CI 控制台默认 cp1252 时，打印中文用例名会 UnicodeEncodeError，先统一成 UTF-8
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import smartroute as sr

# 自测只在临时目录里读写配置/日志/备份/状态，绝不覆盖仓库（或用户）目录下的真实文件。
import atexit
import shutil
import tempfile

_TEST_SANDBOX = Path(tempfile.mkdtemp(prefix="smartroute_tests_"))
sr.RULES_PATH = _TEST_SANDBOX / "rules.json"
sr.LOG_DIR = _TEST_SANDBOX / "日志"
sr.LOG_PATH = sr.LOG_DIR / "router.log"
sr.BACKUP_DIR = _TEST_SANDBOX / "备份"
sr.CORE_DIR = _TEST_SANDBOX / "核心"
sr.PROXY_BACKUP_PATH = _TEST_SANDBOX / ".smartroute_proxy_backup.json"
sr.STATE_PATH = _TEST_SANDBOX / "smartroute_state.json"
atexit.register(shutil.rmtree, str(_TEST_SANDBOX), True)

PASS, FAIL = [], []


def check(name, cond, extra=""):
    if cond:
        PASS.append(name)
        print("  [OK] %s" % name)
    else:
        FAIL.append(name)
        print("  [FAIL] %s %s" % (name, extra))


def fake_engine(resolve_map=None, rules=None):
    eng = sr.RuleEngine(rules or {"process_rules": {}, "domain_rules": []})
    if resolve_map is not None:
        eng.resolve = lambda h: resolve_map.get(h)
    return eng


def test_decide_internal():
    print("== 分流判定：解析到内网地址必须直连 ==")
    eng = fake_engine({"localhost.weixin.qq.com": "127.0.0.1",
                       "intranet.corp": "10.1.2.3",
                       "lan6.localdomain": "::1"})
    for host, ip in (("localhost.weixin.qq.com", "127.0.0.1"),
                     ("intranet.corp", "10.1.2.3"),
                     ("lan6.localdomain", "::1")):
        a, why = eng.decide("weixin.exe", host)
        check("%s -> %s 直连" % (host, ip), a == "direct", "got %s (%s)" % (a, why))

    # 正常的国内/境外判定不受影响
    eng2 = fake_engine({"www.baidu.com": "180.101.50.242", "github.com": "20.205.243.166"})
    a, why = eng2.decide("chrome.exe", "www.baidu.com")
    check("国内域名走直连", a == "direct" and "国内网站" in why, "%s %s" % (a, why))
    a, why = eng2.decide("chrome.exe", "github.com")
    check("境外域名走代理", a == "proxy" and "境外网站" in why, "%s %s" % (a, why))

    # 解析失败兜底
    eng3 = fake_engine({})
    a, why = eng3.decide("chrome.exe", "www.gov.cn")
    check(".cn 域名解析失败仍直连", a == "direct", "%s %s" % (a, why))


def test_decide_priority():
    print("== 规则优先级：进程 > 域名 > 智能 ==")
    rules = {"process_rules": {"chrome.exe": "direct"},
             "domain_rules": [{"suffix": "google.com", "action": "proxy"}]}
    eng = sr.RuleEngine(rules)
    a, why = eng.decide("Chrome.exe", "www.google.com")
    check("进程规则压过域名规则", a == "direct" and "进程规则" in why, "%s %s" % (a, why))
    a, why = eng.decide("firefox.exe", "mail.google.com")
    check("域名规则命中原生后缀", a == "proxy" and "域名规则" in why, "%s %s" % (a, why))
    a, why = eng.decide("firefox.exe", "notgoogle.com")
    check("后缀不误匹配", why != "域名规则：.google.com", why)
    a, why = eng.decide("firefox.exe", "127.0.0.1")
    check("回环 IP 直连", a == "direct", "%s %s" % (a, why))


def test_leak_blocked():
    print("== 防泄漏开关 leak_blocked ==")
    saved = json.loads(json.dumps(sr.RULES))

    def setup(**kw):
        sr.RULES["core"] = {"enabled": kw.get("core", False),
                            "allow_fallback": kw.get("core_fb", False)}
        sr.RULES["upstream"] = {"enabled": kw.get("up", True),
                                "allow_fallback": kw.get("up_fb", True)}

    setup(core=False, up=True, up_fb=True)
    check("上游开 + 允许直连 -> 不拦截", sr.leak_blocked() is False)
    setup(core=False, up=True, up_fb=False)
    check("上游开 + 禁止直连 -> 拦截", sr.leak_blocked() is True)
    setup(core=False, up=False, up_fb=False)
    check("上游关着 -> 不拦截（本来就没代理）", sr.leak_blocked() is False)
    setup(core=True, core_fb=False, up=True, up_fb=True)
    check("多功能订阅开 + 不允许回退 -> 拦截", sr.leak_blocked() is True)
    setup(core=True, core_fb=True, up=True, up_fb=False)
    check("多功能订阅独占 -> 不看上游开关", sr.leak_blocked() is False)

    sr.RULES.clear()
    sr.RULES.update(saved)


def test_pac():
    print("== PAC 生成 ==")
    saved = json.loads(json.dumps(sr.RULES))
    sr.PROXY_PORT = 8899
    sr.RULES["core"] = {"enabled": False, "allow_fallback": False}
    pac = sr.build_pac().decode("utf-8")
    check("非严格模式带 DIRECT 兜底", "PROXY 127.0.0.1:8899; DIRECT" in pac)
    check("内网 IP 判断先确认 IPv4 字面量", "if (isIPv4 && (isInNet(host" in pac)
    check("内网走 DIRECT", 'return "DIRECT"' in pac)
    sr.RULES["dns"] = {"safe": True}
    pac_safe = sr.build_pac().decode("utf-8")
    check("安全 DNS 模式不绕过代理解析普通主机名",
          "isPlainHostName(host)" not in pac_safe)
    check("安全 DNS 模式仍仅对 IPv4 字面量执行内网判断",
          "if (isIPv4 && (isInNet(host" in pac_safe)
    sr.RULES["core"] = {"enabled": True, "allow_fallback": False}
    pac = sr.build_pac().decode("utf-8")
    check("严格模式不给 DIRECT 兜底", "PROXY 127.0.0.1:8899;" not in pac)
    sr.RULES.clear()
    sr.RULES.update(saved)


def test_subscription():
    print("== 订阅解析 ==")
    lines = [
        "trojan://pass123@jp.example.com:443?sni=jp.example.com#%E6%97%A5%E6%9C%AC%E4%B8%9C%E4%BA%AC",
        "trojan://pass123@0.0.0.0:443#%E5%89%A9%E4%BD%99%E6%B5%81%E9%87%8F%2034GB",
        "trojan://pass123@hk.example.com:443#%E5%AE%98%E7%BD%91%E5%AE%A2%E6%9C%8D",
        "trojan://pass123@jp.example.com:443#%E9%87%8D%E5%A4%8D%E8%8A%82%E7%82%B9",
        "trojan://pass456@jp.example.com:443#%E4%B8%8D%E5%90%8C%E5%AF%86%E7%A0%81",
    ]
    b64 = base64.b64encode("\n".join(lines).encode("utf-8")).decode("ascii")
    nodes = sr.parse_subscription(b64)
    names = [n.get("remark") for n in nodes]
    check("base64 订阅解出 2 个不同身份的真实节点", len(nodes) == 2, str(names))
    check("广告节点（0.0.0.0 / 剩余流量 / 官网）被过滤",
          not any(w in " ".join(str(x) for x in names)
                  for w in ("剩余", "官网", "客服")), str(names))
    n = nodes[0] if nodes else {}
    check("Trojan 字段解析正确",
          n.get("proto") == "trojan" and n.get("host") == "jp.example.com"
          and str(n.get("port")) == "443", str(n.get("proto")))
    check("同凭据重复节点去重、不同密码节点保留",
          len(nodes) == 2 and {x.get("pass") for x in nodes} == {"pass123", "pass456"})
    check("Clash YAML 不误当分享链接", sr.parse_subscription("proxies:\n  - name: a") == [])
    secret_url = "https://user:secret@sub.example.com/path/token?key=private"
    check("订阅日志标签不包含账号、路径 token 或查询参数",
          sr._sub_name(secret_url) == "sub.example.com")
    check("无效订阅 URL 不回退输出原始敏感字符串",
          sr._sub_name("https:///private-token") == "未知订阅")


def test_helpers():
    print("== 工具函数 ==")
    check("_fmt_rate 0", sr._fmt_rate(0) == "0 B/s", sr._fmt_rate(0))
    check("_fmt_rate 1536", sr._fmt_rate(1536) == "1.5 KB/s", sr._fmt_rate(1536))
    check("_fmt_rate 2MB", sr._fmt_rate(2 * 1024 * 1024) == "2.00 MB/s", sr._fmt_rate(2 * 1024 * 1024))
    check("_parse_host_port 普通", sr._parse_host_port("example.com:8443", 443) == ("example.com", 8443))
    check("_parse_host_port IPv6", sr._parse_host_port("[2001:db8::1]:443", 443) == ("2001:db8::1", 443))
    check("_parse_host_port 默认端口", sr._parse_host_port("example.com", 443) == ("example.com", 443))
    check("_parse_host_port URL", sr._parse_host_port("https://a.com/x", 80) == ("a.com", 443))

    # 预检：端口 1 基本不可能开，应该很快返回 False
    res = sr._precheck_nodes([{"host": "127.0.0.1", "port": 1},
                              {"host": "", "port": 0}], timeout=0.4)
    check("_precheck_nodes 不可达返回 False", res == [False, False], str(res))


def test_log_async():
    print("== 日志异步落盘 ==")
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="sr_log_"))
    old_dir, old_path = sr.LOG_DIR, sr.LOG_PATH
    old_q, old_lines = sr._disk_queue, list(sr.LOG_LINES)
    try:
        sr.LOG_DIR = tmp
        sr.LOG_PATH = tmp / "router.log"
        sr._disk_queue = sr.queue.Queue()
        sr.LOG_LINES.clear()
        sr._log_writer[0] = None
        sr.log("测试一行", "信息")
        sr.log("测试二行", "自动")
        flushed = sr.flush_log_disk(1.5)
        txt = sr.LOG_PATH.read_text(encoding="utf-8") if sr.LOG_PATH.exists() else ""
        check("flush barrier 确认写盘线程完成", flushed)
        check("两行日志都落盘", "测试一行" in txt and "测试二行" in txt, repr(txt))
        check("LOG_LINES 内存也保留", len(sr.LOG_LINES) == 2)
    finally:
        sr.LOG_DIR, sr.LOG_PATH = old_dir, old_path
        sr._disk_queue = old_q
        sr.LOG_LINES[:] = old_lines
        import shutil
        shutil.rmtree(str(tmp), ignore_errors=True)


def test_doh():
    print("== 安全 DNS（DoH）：查询构造与响应解析 ==")
    q = sr._doh_build_query("example.com", 1)
    check("DoH 查询 ID=0 / QDCOUNT=1", q[:2] == b"\x00\x00" and q[4:6] == b"\x00\x01", q[:12].hex())
    check("DoH 查询带 QNAME", b"\x07example\x03com\x00" in q, q.hex())
    check("DoH 查询 QT=A", q[-4:] == b"\x00\x01\x00\x01", q[-4:].hex())
    check("_doh_parse 空数据返回 None", sr._doh_parse(b"") is None)

    hdr = struct.pack(">HHHHHH", 0, 0x8180, 1, 1, 0, 0)
    ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
    resp = hdr + q[12:] + ans
    check("_doh_parse 解析 A 记录（含压缩指针）", sr._doh_parse(resp, 1) == "93.184.216.34", str(sr._doh_parse(resp, 1)))

    q6 = sr._doh_build_query("example.com", 28)
    ans6 = b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "2606:2800:220:1:248:1893:25c8:1946")
    resp6 = struct.pack(">HHHHHH", 0, 0x8180, 1, 1, 0, 0) + q6[12:] + ans6
    check("_doh_parse 解析 AAAA 记录", sr._doh_parse(resp6, 28) == "2606:2800:220:1:248:1893:25c8:1946", str(sr._doh_parse(resp6, 28)))

    nx = struct.pack(">HHHHHH", 0, 0x8183, 1, 0, 0, 0) + q[12:]
    check("_doh_parse NXDOMAIN 返回 None", sr._doh_parse(nx, 1) is None)

    # 直连 DoH 服务器若使用域名，会触发系统 DNS；安全模式必须拒绝该配置。
    old_exchange, old_fail = sr._doh_exchange, sr._DOH_FAIL[0]
    doh_calls = []
    try:
        sr._DOH_FAIL[0] = 0
        sr._doh_exchange = lambda host, qtype, cfg, timeout=3.5: (doh_calls.append(host) or "1.2.3.4")
        no_proxy = sr._doh_resolve("target.example", {
            "server": "https://resolver.example/dns-query", "via_proxy": False})
        check("直连 DoH 不允许系统 DNS 解析 DoH 服务器域名",
              no_proxy is None and not doh_calls, str(doh_calls))
        via_proxy = sr._doh_resolve("target.example", {
            "server": "https://resolver.example/dns-query", "via_proxy": True})
        check("经本地代理访问域名型 DoH 服务器仍可工作",
              via_proxy == "1.2.3.4" and doh_calls == ["target.example"], str(doh_calls))
    finally:
        sr._doh_exchange, sr._DOH_FAIL[0] = old_exchange, old_fail

    eng = sr.RuleEngine({"process_rules": {}, "domain_rules": [], "dns": {"safe": True}})
    orig = sr._doh_resolve
    called = []

    def fake_doh(host, cfg=None, timeout=3.5):
        called.append(host)
        return "1.2.3.4"
    try:
        sr._doh_resolve = fake_doh
        ip = eng.resolve("doh.test")
    finally:
        sr._doh_resolve = orig
    check("dns.safe 打开时 resolve 走 DoH", ip == "1.2.3.4" and called == ["doh.test"], "%s %s" % (ip, called))
    eng2 = sr.RuleEngine({"process_rules": {}, "domain_rules": []})
    check("默认不走 DoH", not (eng2.raw.get("dns") or {}).get("safe"))


def test_doh_fail_closed_direct():
    print("== 安全 DNS 失败关闭与直连 IP ==")
    saved_engine = sr.RULES_ENGINE
    saved_rules = json.loads(json.dumps(sr.RULES))
    saved_doh = sr._doh_resolve
    saved_getaddrinfo = sr.socket.getaddrinfo
    saved_create = sr.socket.create_connection
    calls = []
    try:
        sr._doh_resolve = lambda host, cfg=None, timeout=3.5: None
        sr.socket.getaddrinfo = lambda *a, **kw: (calls.append(("system_dns", a)) or [])
        eng = sr.RuleEngine({"process_rules": {}, "domain_rules": [],
                             "dns": {"safe": True}})
        check("DoH 失败时不调用系统 DNS",
              eng.resolve("fail-closed.example") is None and not calls, str(calls))

        sr.RULES["dns"] = {"safe": True}
        sr.socket.create_connection = lambda addr, timeout=0: (calls.append(("connect", addr)) or "socket")
        raised = False
        try:
            sr._connect_upstream_socket(("proxy.example", 8080))
        except RuntimeError:
            raised = True
        check("安全 DNS 模式阻断域名型上游端点的系统 DNS",
              raised and not any(x[0] == "connect" for x in calls), str(calls))
        sr._connect_upstream_socket(("localhost", 8080))
        check("安全 DNS 模式允许 localhost 并映射到回环 IP",
              calls[-1] == ("connect", ("127.0.0.1", 8080)), str(calls))
        calls.clear()

        sr.RULES_ENGINE = type("_DohEngine", (), {
            "resolve": lambda self, host: "203.0.113.9"
        })()
        result = sr._connect_direct("direct.example", 443)
        check("安全 DNS 直连使用 DoH 返回的 IP",
              result == "socket" and calls[-1] == ("connect", ("203.0.113.9", 443)),
              str(calls))

        calls.clear()
        sr.RULES_ENGINE = type("_FailEngine", (), {
            "resolve": lambda self, host: None
        })()
        raised = False
        try:
            sr._connect_direct("unresolved.example", 443)
        except RuntimeError:
            raised = True
        check("安全 DNS 解析失败时阻断直连",
              raised and not calls, str(calls))
    finally:
        sr.RULES_ENGINE = saved_engine
        sr.RULES.clear()
        sr.RULES.update(saved_rules)
        sr._doh_resolve = saved_doh
        sr.socket.getaddrinfo = saved_getaddrinfo
        sr.socket.create_connection = saved_create


def test_core_match_full_node_identity():
    print("== 内核节点身份完整比较 ==")
    import tempfile
    saved_dir, saved_running, saved_builder = sr.CORE_DIR, sr.core_running, sr.build_xray_config
    try:
        with tempfile.TemporaryDirectory() as tmp:
            sr.CORE_DIR = Path(tmp)
            sr.core_running = lambda: True
            sr.build_xray_config = lambda node, hp, sp: {
                "outbounds": [{"tag": "proxy", "settings": {"id": node.get("id")}}],
            }
            cfg = {"inbounds": [
                {"tag": "http-in", "port": 8899},
                {"tag": "socks-in", "port": 1080}],
                "outbounds": [{"tag": "proxy", "settings": {"id": "uuid-old"}}]}
            (sr.CORE_DIR / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
            check("相同地址端口但凭据不同不能命中运行态缓存",
                  sr._core_matches({"host": "same.example", "port": 443, "id": "uuid-new"}) is False)
            check("完整出口配置相同才复用运行中的内核",
                  sr._core_matches({"host": "same.example", "port": 443, "id": "uuid-old"}) is True)
    finally:
        sr.CORE_DIR, sr.core_running, sr.build_xray_config = saved_dir, saved_running, saved_builder


def test_node_switch_rollback_and_stale_upstream():
    print("== 节点回滚与失效上游清理 ==")
    names = ("core_cfg", "pool_nodes", "_precheck_nodes", "_current_key",
             "core_running", "start_core", "test_core", "stop_core",
             "_fallback_subscriptions", "save_rules_quiet", "notify_ui", "log")
    saved = {n: getattr(sr, n) for n in names}
    c = {"node": {"host": "old.example", "port": 443, "proto": "vmess"},
         "pool_idx": 0, "pool": [{"host": "candidate.example", "port": 443}],
         "pool_url": "old-sub", "last_fetch": 123, "sub_url": "old-sub", "link": "old-sub"}
    running = [True]
    starts = []
    try:
        sr.core_cfg = lambda: c
        sr.pool_nodes = lambda: list(c["pool"])
        sr._precheck_nodes = lambda nodes: [True] * len(nodes)
        sr._current_key = lambda: None
        sr.core_running = lambda: running[0]
        def start(node):
            starts.append((node or {}).get("host"))
            running[0] = True
            return True
        sr.start_core = start
        sr.test_core = lambda: ((c["node"].get("host") == "old.example"),
                                "candidate rejected")
        sr.stop_core = lambda: running.__setitem__(0, False)
        sr._fallback_subscriptions = lambda: False
        sr.save_rules_quiet = lambda: None
        sr.notify_ui = lambda: None
        sr.log = lambda *a, **k: None
        result = sr.switch_node()
        check("切换失败后重新启动并验证原节点",
              result is False and starts == ["candidate.example", "old.example"]
              and c["node"].get("host") == "old.example" and running[0],
              "starts=%s node=%s running=%s" % (starts, c["node"], running[0]))
        check("失败回滚恢复订阅池及订阅 URL",
              c["pool"][0]["host"] == "candidate.example"
              and c["pool_url"] == "old-sub" and c["sub_url"] == "old-sub",
              str(c))
    finally:
        for n, v in saved.items():
            setattr(sr, n, v)

    state_saved = sr.STATE
    names = ("core_cfg", "up_cfg", "arp_hosts", "_probe", "_is_self", "save_state", "log")
    saved = {n: getattr(sr, n) for n in names}
    try:
        sr.STATE = {"last_good": "dead.example", "port": 1080, "mode": "socks", "ts": 1}
        sr.core_cfg = lambda: {"enabled": False}
        sr.up_cfg = lambda: {"enabled": True}
        sr.arp_hosts = lambda: []
        sr._probe = lambda host, port: None
        sr._is_self = lambda host, port: False
        sr.save_state = lambda state: None
        sr.log = lambda *a, **k: None
        found = sr.scan_upstream()
        check("全量扫描无可用上游时清除 last_good",
              found is None and sr.STATE["last_good"] is None
              and sr.STATE["port"] is None and sr.STATE["mode"] is None,
              str(sr.STATE))
    finally:
        sr.STATE = state_saved
        for n, v in saved.items():
            setattr(sr, n, v)


def test_factory_reset_source_mode():
    print("== 源码模式恢复出厂 ==")
    import tempfile
    import shutil
    tmp = Path(tempfile.mkdtemp(prefix="sr_factory_"))
    base = tmp / "app"
    base.mkdir()
    core = base / "核心"
    logs = base / "日志"
    backups = base / "备份"
    for p in (core, logs, backups):
        p.mkdir()
    rules_path = base / "rules.json"
    rules_path.write_text(json.dumps({"process_rules": {"custom.exe": "proxy"}}),
                          encoding="utf-8")
    state_saved = sr.STATE
    saved_names = ("BASE", "BUNDLED", "RULES_PATH", "CORE_DIR", "LOG_DIR",
                   "BACKUP_DIR", "STATE_PATH", "stop_core", "log",
                   "flush_log_disk", "RULES_ENGINE")
    saved = {n: getattr(sr, n) for n in saved_names}
    old_rules = json.loads(json.dumps(sr.RULES))
    try:
        sr.BASE, sr.BUNDLED = base, base
        sr.RULES_PATH, sr.CORE_DIR = rules_path, core
        sr.LOG_DIR, sr.BACKUP_DIR = logs, backups
        sr.STATE_PATH = base / "smartroute_state.json"
        sr.STATE = {"last_good": "old.example"}
        sr.RULES.clear()
        sr.RULES.update({"process_rules": {"custom.exe": "proxy"}})
        sr.stop_core = lambda: None
        sr.log = lambda *a, **k: None
        sr.flush_log_disk = lambda *a, **k: None
        sr.RULES_ENGINE = type("_Engine", (), {"reload": lambda self, rules: None})()
        ok, msg = sr.factory_reset()
        data = json.loads(rules_path.read_text(encoding="utf-8"))
        check("源码模式真正恢复默认规则",
              ok and data.get("default") == "auto"
              and data.get("process_rules") == {} and data.get("domain_rules") == [],
              "%s %s %s" % (ok, msg, data))
        check("恢复出厂同时清空内存状态", sr.STATE == {})
    finally:
        sr.STATE = state_saved
        sr.RULES.clear()
        sr.RULES.update(old_rules)
        for n, v in saved.items():
            setattr(sr, n, v)
        shutil.rmtree(str(tmp), ignore_errors=True)


def test_atomic_rules_save():
    print("== 规则文件原子保存 ==")
    import tempfile
    from pathlib import Path
    old_path = sr.RULES_PATH
    old_rules = json.loads(json.dumps(sr.RULES))
    tmp = Path(tempfile.mkdtemp(prefix="sr_rules_atomic_"))
    try:
        sr.RULES_PATH = tmp / "rules.json"
        sr.RULES.clear()
        sr.RULES.update({"domain_rules": [{"suffix": "example.com", "action": "proxy"}],
                         "process_rules": {"demo.exe": "direct"}})
        sr.save_rules_quiet()
        data = json.loads(sr.RULES_PATH.read_text(encoding="utf-8"))
        check("规则 JSON 完整且可解析", data["domain_rules"][0]["suffix"] == "example.com"
              and data["process_rules"]["demo.exe"] == "direct", str(data))
        check("原子替换后无残留临时文件",
              not list(tmp.glob("rules.json.*.tmp")), str(list(tmp.iterdir())))
        # 多线程并发保存不能留下截断或混合 JSON。
        errors = []
        def writer(i):
            try:
                sr.RULES["writer_%d" % i] = {"value": i}
                sr.save_rules_quiet()
            except Exception as e:
                errors.append(str(e))
        threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        final = json.loads(sr.RULES_PATH.read_text(encoding="utf-8"))
        check("并发保存后 JSON 仍完整", not errors and all(
            final.get("writer_%d" % i, {}).get("value") == i for i in range(8)),
            "%s %s" % (errors, final))
    finally:
        sr.RULES_PATH = old_path
        sr.RULES.clear()
        sr.RULES.update(old_rules)
        import shutil
        shutil.rmtree(str(tmp), ignore_errors=True)


def test_update():
    print("== 在线更新：只检查、提示，不自动安装 ==")
    check("版本号比较", sr._ver_tuple("2.10") > sr._ver_tuple("2.2")
          and sr._ver_tuple("v2.2.0") == sr._ver_tuple("2.2"))
    valid_sha = "a" * 64
    m = sr.parse_manifest('{"version":"2.3","url":"https://x/a.exe","sha256":"%s","notes":"新功能"}' % valid_sha)
    check("清单解析与 SHA256 标准化",
          m["version"] == "2.3" and m["sha256"] == valid_sha and m["notes"] == "新功能", str(m))
    for bad_manifest in (
        '{"version":"2.4","url":"http://x/a.exe","sha256":"%s"}' % valid_sha,
        '{"version":"2.4","url":"https://x/a.exe","sha256":"ABC"}',
        '{"version":"2.4","url":"https://user:pass@x/a.exe","sha256":"%s"}' % valid_sha,
    ):
        raised = False
        try:
            sr.parse_manifest(bad_manifest)
        except ValueError:
            raised = True
        check("拒绝非 HTTPS、无效哈希或带凭据的更新地址", raised, bad_manifest)
    raised = False
    try:
        sr.smart_download("http://x/a.exe", "ignored.exe")
    except ValueError:
        raised = True
    check("更新下载器拒绝 HTTP 明文地址", raised)
    for bad in ("nope", '{"url":"x"}', "[]"):
        raised = False
        try:
            sr.parse_manifest(bad)
        except ValueError:
            raised = True
        check("非法清单报错：%s" % bad[:16], raised)
    has_new, m2, err = sr.check_update("https://x/update.json",
                                       fetcher=lambda u: '{"version":"9.9","url":"https://x/a.exe","notes":"n"}')
    check("有新版本 → has_new True", has_new and m2["version"] == "9.9" and not err, "%s %s %s" % (has_new, m2, err))
    has_new, m2, err = sr.check_update("https://x/update.json", fetcher=lambda u: '{"version":"0.1"}')
    check("旧版本 → has_new False", has_new is False and not err, "%s %s" % (has_new, err))
    has_new, m2, err = sr.check_update("")
    check("没配地址给出提示", has_new is False and "还没配置" in err, str(err))

    def boom(u):
        raise RuntimeError("断网")
    has_new, m2, err = sr.check_update("https://x/update.json", fetcher=boom)
    check("拉取失败返回错误", has_new is False and "断网" in err, str(err))

    saved_u = sr.RULES.get("update")
    try:
        sr.RULES.pop("update", None)
        uc = sr.update_cfg()
        check("update_cfg 默认无缓存新版", uc["latest_info"] == {} and sr.cached_new_update() == ("", {}))
        uc["latest"] = "0.1"
        uc["latest_info"] = {"version": "0.1", "url": "https://x/a.exe"}
        check("旧版本缓存不算新版", sr.cached_new_update() == ("", {}))
        uc["latest"] = "9.9"
        uc["latest_info"] = {"version": "9.9", "url": "https://x/a.exe", "notes": "n"}
        v, info = sr.cached_new_update()
        check("缓存的新版本不联网也能直接取出", v == "9.9" and info.get("url") == "https://x/a.exe",
              "%s %s" % (v, info))
        uc["latest"] = "9.9"
        uc["latest_info"] = {}
        v, info = sr.cached_new_update()
        check("只有版本号没有清单也能识别新版", v == "9.9" and info == {}, "%s %s" % (v, info))
        uc["latest"] = "0.1"
        uc["latest_info"] = {"version": "9.9"}
        check("缓存清单里的版本优先于 latest", sr.cached_new_update()[0] == "9.9")
    finally:
        if saved_u is None:
            sr.RULES.pop("update", None)
        else:
            sr.RULES["update"] = saved_u


def test_import_export():
    print("== 配置导出 / 导入 ==")
    import shutil
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="sr_cfg_"))
    saved = json.loads(json.dumps(sr.RULES))
    try:
        sr.RULES["process_rules"] = {"demo.exe": "proxy"}
        out = tmp / "cfg.json"
        sr.export_config(out)
        data = json.loads(out.read_text(encoding="utf-8"))
        check("导出文件带 rules", isinstance(data.get("rules"), dict)
              and data["rules"]["process_rules"].get("demo.exe") == "proxy")
        rules = sr.load_config_file(out)
        check("导出的文件能原样导入", rules["process_rules"].get("demo.exe") == "proxy")
        rules2 = sr.validate_import_config({"process_rules": {"a.exe": "direct"}})
        check("也接受裸 rules 对象", rules2["process_rules"] == {"a.exe": "direct"})
        rules3 = sr.validate_import_config({"rules": {"domain_rules": []}})
        check("保留空 domain_rules 列表", rules3 == {"domain_rules": []})
        for junk in ([], {"foo": 1}, {"rules": []}, {"process_rules": []}):
            raised = False
            try:
                sr.validate_import_config(junk)
            except ValueError:
                raised = True
            check("拒绝非法导入：%s" % str(junk)[:24], raised)
    finally:
        sr.RULES.clear()
        sr.RULES.update(saved)
        shutil.rmtree(str(tmp), ignore_errors=True)


def test_http_body_framing():
    print("== HTTP 请求体 framing ==")
    import io
    check("CONNECT 隧道禁用 rfile 预读，避免 TLS 首包丢失",
          sr.ProxyHandler.rbufsize == 0, str(sr.ProxyHandler.rbufsize))
    chunked = (b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n"
               b"X-Checksum: ok\r\n\r\n")
    got = sr._read_http_request_body(io.BytesIO(chunked),
                                     {"Transfer-Encoding": "chunked"})
    check("chunked 请求体保留原始 framing 与 trailers", got == chunked, repr(got))
    fixed = sr._read_http_request_body(io.BytesIO(b"payload"),
                                       {"Content-Length": "7"})
    check("Content-Length 请求体完整读取", fixed == b"payload", repr(fixed))
    raised = False
    try:
        sr._read_http_request_body(io.BytesIO(b"short"),
                                   {"Content-Length": "10"})
    except ValueError:
        raised = True
    check("截断请求体被拒绝", raised)
    raised = False
    try:
        sr._read_http_request_body(io.BytesIO(b"abc"),
                                   {"Transfer-Encoding": "gzip"})
    except ValueError:
        raised = True
    check("不支持的 Transfer-Encoding 被拒绝", raised)
    from email.message import Message
    ambiguous = Message()
    ambiguous["Transfer-Encoding"] = "chunked"
    ambiguous["Content-Length"] = "4"
    raised = False
    try:
        sr._read_http_request_body(io.BytesIO(b"0\r\n\r\n"), ambiguous)
    except ValueError:
        raised = True
    check("同时出现 Transfer-Encoding 和 Content-Length 时拒绝请求", raised)
    duplicate = Message()
    duplicate["Content-Length"] = "4"
    duplicate["Content-Length"] = "4"
    raised = False
    try:
        sr._read_http_request_body(io.BytesIO(b"data"), duplicate)
    except ValueError:
        raised = True
    check("重复 Content-Length 被拒绝", raised)
    invalid = False
    try:
        sr._read_http_request_body(io.BytesIO(b""), {"Content-Length": "+1"})
    except ValueError:
        invalid = True
    check("非十进制 Content-Length 被拒绝", invalid)


def test_plain_http_upstream_forwarding():
    print("== HTTP 请求经上游转发 ==")
    import io
    from email.message import Message

    class _Target:
        def __init__(self):
            self.sent = b""
            self.reads = [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", b""]
        def sendall(self, data):
            self.sent += data
        def recv(self, n):
            return self.reads.pop(0) if self.reads else b""
        def close(self):
            pass

    class _Client:
        def __init__(self):
            self.sent = b""
        def sendall(self, data):
            self.sent += data

    saved = (sr.get_upstream, sr.leak_blocked, sr._upstream_auth,
             sr.RULES_ENGINE, sr.socket.create_connection, sr._connect_upstream)
    try:
        target = _Target()
        calls = []
        sr.get_upstream = lambda: ("127.0.0.1", 8080, "http")
        sr.leak_blocked = lambda: False
        sr._upstream_auth = lambda up: ("alice", "secret")
        sr.RULES_ENGINE = type("_Eng", (), {"decide": lambda self, p, h: ("proxy", "test")})()
        sr.socket.create_connection = lambda addr, timeout=0: (calls.append((addr, timeout)) or target)

        h = sr.ProxyHandler.__new__(sr.ProxyHandler)
        h.headers = Message()
        h.headers["Host"] = "example.com"
        h.headers["Content-Length"] = "7"
        h.headers["Proxy-Authorization"] = "Basic client-secret"
        h.headers["X-Test"] = "yes"
        h.path = "http://example.com/upload?q=1"
        h.command = "POST"
        h.rfile = io.BytesIO(b"payload")
        h.client_address = ("127.0.0.1", 12345)
        h.connection = _Client()
        h.close_connection = False
        h._client_proc = lambda: "test.exe"
        h._plain_http()
        wire = target.sent.decode("iso-8859-1", "ignore")
        check("HTTP 上游收到 absolute-form 请求目标",
              wire.startswith("POST http://example.com/upload?q=1 HTTP/1.1"), wire[:100])
        check("HTTP 上游添加配置的 Basic 认证",
              "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0" in wire, wire)
        check("客户端 Proxy-Authorization 不泄漏",
              wire.count("Proxy-Authorization:") == 1 and "client-secret" not in wire, wire)
        check("HTTP 上游连接的是代理端点",
              calls and calls[0][0] == ("127.0.0.1", 8080), str(calls))
        check("HTTP 上游请求体完整转发", wire.endswith("payload"), repr(wire[-20:]))

        # SOCKS5 上游应先建立目标隧道，再发送 origin-form 请求。
        socks_target = _Target()
        sr.get_upstream = lambda: ("127.0.0.1", 1080, "socks")
        sr._connect_upstream = lambda up, host, port: socks_target
        h2 = sr.ProxyHandler.__new__(sr.ProxyHandler)
        h2.headers = Message()
        h2.headers["Host"] = "example.com"
        h2.headers["Proxy-Authorization"] = "Basic client-secret"
        h2.path = "http://example.com/upload?q=1"
        h2.command = "GET"
        h2.rfile = io.BytesIO(b"")
        h2.client_address = ("127.0.0.1", 12346)
        h2.connection = _Client()
        h2.close_connection = False
        h2._client_proc = lambda: "test.exe"
        h2._plain_http()
        socks_wire = socks_target.sent.decode("iso-8859-1", "ignore")
        check("SOCKS5 上游使用 origin-form 请求目标",
              socks_wire.startswith("GET /upload?q=1 HTTP/1.1"), socks_wire[:100])
        check("SOCKS5 隧道不转发客户端代理认证头",
              "Proxy-Authorization:" not in socks_wire and "client-secret" not in socks_wire,
              socks_wire)

        # origin-form 请求经 HTTP 上游时，必须补全 absolute-form，并保留 Host 端口。
        http_origin_target = _Target()
        sr.get_upstream = lambda: ("127.0.0.1", 8080, "http")
        sr.socket.create_connection = lambda addr, timeout=0: http_origin_target
        h3 = sr.ProxyHandler.__new__(sr.ProxyHandler)
        h3.headers = Message()
        h3.headers["Host"] = "example.com:8080"
        h3.path = "/upload?q=1"
        h3.command = "GET"
        h3.rfile = io.BytesIO(b"")
        h3.client_address = ("127.0.0.1", 12347)
        h3.connection = _Client()
        h3.close_connection = False
        h3._client_proc = lambda: "test.exe"
        h3._plain_http()
        origin_wire = http_origin_target.sent.decode("iso-8859-1", "ignore")
        check("HTTP 上游将 origin-form 转为 absolute-form 并保留端口",
              origin_wire.startswith("GET http://example.com:8080/upload?q=1 HTTP/1.1")
              and "Host: example.com:8080" in origin_wire, origin_wire[:160])

        # Expect: 100-continue 必须先给客户端临时响应，再读取请求体。
        expect_target = _Target()
        sr.socket.create_connection = lambda addr, timeout=0: expect_target
        h4 = sr.ProxyHandler.__new__(sr.ProxyHandler)
        h4.headers = Message()
        h4.headers["Host"] = "example.com"
        h4.headers["Content-Length"] = "4"
        h4.headers["Expect"] = "100-continue"
        h4.headers["Connection"] = "X-Hop"
        h4.headers["X-Hop"] = "must-not-forward"
        h4.path = "http://example.com/upload"
        h4.command = "POST"
        h4.rfile = io.BytesIO(b"data")
        h4.client_address = ("127.0.0.1", 12348)
        h4.connection = _Client()
        h4.close_connection = False
        h4._client_proc = lambda: "test.exe"
        h4._plain_http()
        expect_client_wire = h4.connection.sent
        expect_upstream_wire = expect_target.sent.decode("iso-8859-1", "ignore")
        check("Expect: 100-continue 在读取请求体前响应客户端",
              expect_client_wire.startswith(b"HTTP/1.1 100 Continue\r\n\r\n"),
              repr(expect_client_wire[:80]))
        check("Expect 请求体完整转发", expect_upstream_wire.endswith("data"), expect_upstream_wire[-80:])
        check("Connection 指定的 hop-by-hop 头不会转发",
              "X-Hop:" not in expect_upstream_wire and "must-not-forward" not in expect_upstream_wire,
              expect_upstream_wire)
    finally:
        (sr.get_upstream, sr.leak_blocked, sr._upstream_auth,
         sr.RULES_ENGINE, sr.socket.create_connection, sr._connect_upstream) = saved


def test_upstream_profile_tunnel_check():
    print("== 上游真实隧道验证逻辑 ==")
    original = sr._connect_upstream
    calls = []
    class FakeSocket:
        def close(self):
            pass
    try:
        def fake_connect(up, host, port, auth_override=None):
            calls.append((up, host, port, auth_override))
            return FakeSocket()
        sr._connect_upstream = fake_connect
        profile = {"host": "192.168.1.30", "port": 7890, "proto": "http",
                   "auth_user": "tester", "auth_pass": "secret"}
        ok, elapsed, detail = sr.test_upstream_profile(profile)
        check("隧道验证使用所选代理独立认证信息",
              ok and calls[-1][3] == ("tester", "secret"), str(calls))
        check("隧道验证连接目标为 HTTPS CONNECT 目标",
              calls[-1][1:] == ("1.1.1.1", 443, ("tester", "secret")), str(calls))
        def fail_connect(up, host, port, auth_override=None):
            raise RuntimeError("认证失败")
        sr._connect_upstream = fail_connect
        ok, elapsed, detail = sr.test_upstream_profile(profile)
        check("隧道验证失败时返回明确原因", not ok and "认证失败" in detail, detail)
    finally:
        sr._connect_upstream = original

def test_upstream_profiles():
    print("== 多上游代理配置与手动选择 ==")
    saved_rules = json.loads(json.dumps(sr.RULES))
    saved_state = dict(sr.STATE)
    sr.STATE.clear()
    try:
        sr.RULES["core"] = {"enabled": False}
        sr.RULES["upstream"] = {"enabled": True, "mode": "auto"}
        first = sr.save_upstream_profile("192.168.1.10", 7890, "http",
                                         name="客厅代理", auth_user="alice", auth_pass="a1")
        second = sr.save_upstream_profile("192.168.1.20", 1080, "socks",
                                          name="书房代理", auth_user="bob", auth_pass="b2")
        profiles = sr.upstream_profiles()
        check("可保存同一局域网内多个不同上游代理",
              len(profiles) == 2 and {p["id"] for p in profiles} == {first, second},
              str(profiles))
        p = sr.select_upstream_profile(first)
        check("手动选择后 get_upstream 指向所选代理",
              sr.get_upstream() == ("192.168.1.10", 7890, "http"), str(sr.get_upstream()))
        check("每个上游使用各自独立的认证信息",
              sr._upstream_auth(sr.get_upstream()) == ("alice", "a1"),
              str(sr._upstream_auth(sr.get_upstream())))
        sr.select_upstream_profile(second)
        check("切换到第二个代理后端点与协议正确",
              sr.get_upstream() == ("192.168.1.20", 1080, "socks"), str(sr.get_upstream()))
        check("切换后认证信息同步切换",
              sr._upstream_auth(sr.get_upstream()) == ("bob", "b2"),
              str(sr._upstream_auth(sr.get_upstream())))
        sr.remove_upstream_profile(second)
        check("删除当前选中代理后恢复自动模式",
              sr.up_cfg().get("mode") == "auto" and sr.get_upstream() is None,
              str(sr.up_cfg()))
        invalid = False
        try:
            sr.save_upstream_profile("bad-host", 70000, "http")
        except ValueError:
            invalid = True
        check("无效端口不能保存为上游配置", invalid)
    finally:
        sr.RULES.clear()
        sr.RULES.update(saved_rules)
        sr.STATE.clear()
        sr.STATE.update(saved_state)



def test_upstream_health_helpers():
    print("== 多上游健康状态与延迟排序 ==")
    saved = json.loads(json.dumps(sr.RULES))
    try:
        sr.RULES["core"] = {"enabled": False}
        sr.RULES["upstream"] = {"enabled": True, "mode": "auto", "profiles": []}
        slow = sr.save_upstream_profile("192.168.1.31", 8080, "http", name="慢代理")
        fast = sr.save_upstream_profile("192.168.1.32", 8080, "http", name="快代理")
        check("新代理健康状态默认为 unknown",
              all(p.get("health") == "unknown" for p in sr.upstream_profiles()))
        check("可持久化成功检测结果和延迟",
              sr.update_upstream_profile_health(slow, True, 180, "")
              and next(p for p in sr.upstream_profiles() if p["id"] == slow).get("latency_ms") == 180)
        check("失败计数递增且记录失败状态",
              sr.update_upstream_profile_health(fast, False, 40, "认证失败")
              and next(p for p in sr.upstream_profiles() if p["id"] == fast).get("failures") == 1
              and next(p for p in sr.upstream_profiles() if p["id"] == fast).get("health") == "bad")
        sr.update_upstream_profile_health(fast, False, 45, "仍失败")
        check("连续失败次数持续累加",
              next(p for p in sr.upstream_profiles() if p["id"] == fast).get("failures") == 2)
        sr.update_upstream_profile_health(fast, True, 25, "")
        check("恢复可用后失败计数清零",
              next(p for p in sr.upstream_profiles() if p["id"] == fast).get("failures") == 0)
        order = [p["id"] for p in sr.upstream_health_summary()]
        check("健康代理优先且按延迟升序排列", order == [fast, slow], str(order))
        check("健康检测不会擅自改变当前选中的上游",
              sr.up_cfg().get("selected_profile") == fast)
    finally:
        sr.RULES.clear()
        sr.RULES.update(saved)


def test_upstream_auth():
    print("== 上游代理认证 ==")
    http_node = sr.parse_share_link("http://alice:secret@proxy.example/path")
    socks_node = sr.parse_share_link("socks5://bob:pw@proxy.example")
    http_out = sr.build_xray_config(http_node, 19001, 19002)["outbounds"][0]
    socks_out = sr.build_xray_config(socks_node, 19001, 19002)["outbounds"][0]
    check("HTTP 节点默认端口为 8080 且认证进入 Xray 配置",
          http_node["port"] == 8080
          and http_out["settings"]["servers"][0]["users"] == [{"user": "alice", "pass": "secret"}],
          str(http_out))
    check("SOCKS5 节点默认端口 1080 且认证进入 Xray 配置",
          socks_node["port"] == 1080
          and socks_out["settings"]["servers"][0]["users"] == [{"user": "bob", "pass": "pw"}],
          str(socks_out))
    saved = json.loads(json.dumps(sr.RULES))
    saved_auth_helpers = (sr._connect_upstream_socket, sr._upstream_auth)
    try:
        sr.RULES["core"] = {"enabled": False}
        sr.RULES["upstream"] = {"enabled": True, "auth_user": "bob", "auth_pass": "s3cret"}
        u, pw = sr._upstream_auth(("192.168.1.2", 8080, "http"))
        check("普通上游取到账号密码", (u, pw) == ("bob", "s3cret"), "%s %s" % (u, pw))
        u2, p2 = sr._upstream_auth(("127.0.0.1", sr.CORE_HTTP_PORT, "http"))
        check("多功能订阅本地端口不发认证", (u2, p2) == ("", ""), "%s %s" % (u2, p2))
        line = sr._http_auth_line("bob", "s3cret")
        expect = "Proxy-Authorization: Basic " + base64.b64encode(b"bob:s3cret").decode()
        check("HTTP Basic 认证头正确", line == expect, line)
        pkt = sr._socks_auth_packet("bob", "s3cret")
        check("SOCKS5 认证包符合 RFC1929", pkt == b"\x01\x03bob\x06s3cret", str(pkt))

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        got = {}

        def serve():
            c, _ = srv.accept()
            try:
                got["hello"] = c.recv(16)
                c.sendall(b"\x05\x02")
                got["auth"] = c.recv(64)
                c.sendall(b"\x01\x00")
                got["req"] = c.recv(64)
                c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00HELLO")
            finally:
                c.close()
                srv.close()
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        s = sr._connect_upstream(("127.0.0.1", port, "socks"), "93.184.216.34", 443)
        got["ok"] = s is not None
        got["early_data"] = s.recv(5) if s else b""
        s.close()
        t.join(timeout=3)
        check("SOCKS5 上游认证握手成功",
              got.get("hello", b"").startswith(b"\x05\x02")
              and got.get("auth") == b"\x01\x03bob\x06s3cret" and got.get("ok"), str(got))
        check("SOCKS CONNECT 响应后的首批隧道数据不丢失",
              got.get("early_data") == b"HELLO", repr(got.get("early_data")))

        class _FakeSock:
            def __init__(self, reads):
                self.reads = list(reads)
                self.sent = []
                self.closed = False
            def settimeout(self, value):
                pass
            def sendall(self, data):
                self.sent.append(data)
            def recv(self, n):
                if not self.reads:
                    return b""
                data = self.reads.pop(0)
                return data[:n]
            def close(self):
                self.closed = True

        # IPv6 字面量必须使用 SOCKS ATYP=IPv6，而不是作为域名发送。
        ipv6_sock = _FakeSock([b"\x05\x00", b"\x05\x00\x00\x04",
                               b"\x00" * 16, b"\x00\x00"])
        sr._connect_upstream_socket = lambda *a, **k: ipv6_sock
        sr._upstream_auth = lambda up: ("", "")
        tunnel = sr._connect_upstream(("127.0.0.1", 1080, "socks"), "2001:db8::1", 443)
        tunnel.close()
        check("SOCKS5 IPv6 目标使用 ATYP=IPv6",
              len(ipv6_sock.sent) >= 2 and ipv6_sock.sent[1].startswith(b"\x05\x01\x00\x04"),
              repr(ipv6_sock.sent))

        # 上游拒绝认证方法时必须关闭已建立的 TCP socket。
        failed_sock = _FakeSock([b"\x05\xff"])
        sr._connect_upstream_socket = lambda *a, **k: failed_sock
        failed = False
        try:
            sr._connect_upstream(("127.0.0.1", 1080, "socks"), "example.com", 443)
        except RuntimeError:
            failed = True
        check("SOCKS 握手失败会关闭 socket", failed and failed_sock.closed)
    finally:
        sr._connect_upstream_socket, sr._upstream_auth = saved_auth_helpers
        sr.RULES.clear()
        sr.RULES.update(saved)


def test_proxy_recovery_helpers():
    print("== Windows 系统代理快照恢复计划 ==")
    saved_path = sr.PROXY_BACKUP_PATH
    import tempfile
    import shutil
    tmp = Path(tempfile.mkdtemp(prefix="sr_proxy_"))
    try:
        sr.PROXY_BACKUP_PATH = tmp / "proxy_backup.json"
        original = {
            "AutoConfigURL": "https://proxy.example/pac",
            "ProxyEnable": 1,
            "ProxyServer": "proxy.example:8080",
            "ProxyOverride": "localhost;*.internal",
        }
        managed = {
            "AutoConfigURL": "http://127.0.0.1:8765/proxy.pac",
            "ProxyEnable": 1,
            "ProxyServer": "127.0.0.1:9911",
            "ProxyOverride": "localhost;127.*",
        }
        sr._save_proxy_snapshot(original, managed["AutoConfigURL"],
                                managed["ProxyServer"], managed["ProxyOverride"])
        loaded = sr._load_proxy_snapshot()
        check("代理快照原子保存并可重新读取",
              loaded is not None and all(loaded.get(k) == v for k, v in original.items())
              and loaded.get("__managed__") == managed, str(loaded))
        plan = sr._proxy_restore_plan(loaded, managed, port=8899)
        check("恢复计划使用持久化的接管端口而非默认端口",
              plan == original, str(plan))
        changed = dict(managed)
        changed["ProxyOverride"] = "user-custom-bypass"
        plan2 = sr._proxy_restore_plan(loaded, changed, port=8899)
        check("用户后来修改的 ProxyOverride 不会被覆盖",
              "ProxyOverride" not in plan2 and plan2.get("ProxyServer") == original["ProxyServer"],
              str(plan2))
        not_owned = dict(original)
        plan3 = sr._proxy_restore_plan(loaded, not_owned, port=8899)
        check("当前注册表不再含 SmartRoute 接管标记时不恢复旧快照",
              plan3 == {}, str(plan3))
        check("清理代理快照成功", sr._clear_proxy_snapshot()
              and not sr.PROXY_BACKUP_PATH.exists())
    finally:
        sr.PROXY_BACKUP_PATH = saved_path
        shutil.rmtree(str(tmp), ignore_errors=True)


def test_guard_health_helpers():
    print("== 守护 / 体检 辅助 ==")
    st = sr.read_system_proxy()
    check("read_system_proxy 返回四个键",
          set(st.keys()) == {"ProxyEnable", "ProxyServer", "AutoConfigURL", "ProxyOverride"}, str(st.keys()))
    saved = json.loads(json.dumps(sr.RULES))
    old_eng = sr.RULES_ENGINE
    o1, o2, o3 = sr._http_get_via, sr.fetch_exit_ip, sr._tcp_open
    try:
        sr.RULES["dns"] = {"safe": True}
        check("dns_cfg 补默认值", sr.dns_cfg()["safe"] is True and sr.dns_cfg()["server"].startswith("https://"))
        sr.RULES.pop("guard", None)
        check("guard_cfg 默认开启", sr.guard_cfg()["enabled"] is True)
        sr.RULES.pop("update", None)
        uc = sr.update_cfg()
        check("update_cfg 默认不自动检查", uc["auto_check"] is False)
        check("update_cfg 默认指向官方清单", uc["manifest"] == sr.UPDATE_MANIFEST and uc["manifest"].startswith("https://"))
        check("官方清单地址是 update.json", sr.UPDATE_MANIFEST.endswith("/main/update.json"))
        check("开机自启命令包含托盘启动参数", sr._autostart_cmd().endswith("--tray"))

        class _FakeEng:
            def resolve(self, h):
                return "110.242.68.66"
        sr.RULES_ENGINE = _FakeEng()
        sr._http_get_via = lambda url, proxy=None, timeout=6, limit=1024: (False, 0, 1, "offline")
        sr.fetch_exit_ip = lambda proxy=None, timeout=5: "1.2.3.4" if proxy is None else "5.6.7.8"
        sr._tcp_open = lambda host, port, timeout=0.5: False
        res = sr.run_health_checks()
        names = [r[0] for r in res]
        check("体检返回 9 项且状态合法",
              len(res) == 9 and all(r[1] in ("ok", "warn", "bad", "info") for r in res), str(names))
        check("体检包含关键项",
              any("系统代理" in n for n in names) and any("出口 IP" in n for n in names)
              and any("DNS" in n for n in names), str(names))
        d = dict((r[0], r[1]) for r in res)
        check("代理出口与直连不同 → 出口 IP 项判定 ok", d.get("出口 IP 对比") == "ok", str(d))
        check("引号引擎端口不通 → 分流引擎项判 bad", d.get("分流引擎 8899") == "bad", str(d))
    finally:
        sr.RULES.clear()
        sr.RULES.update(saved)
        sr._http_get_via, sr.fetch_exit_ip, sr._tcp_open = o1, o2, o3
        sr.RULES_ENGINE = old_eng


def test_lang():
    print("== 界面语言 中文 / English ==")
    old = sr.LANG[0]
    saved = json.loads(json.dumps(sr.RULES))
    try:
        sr.LANG[0] = "zh"
        check("中文下 L 原样返回", sr.L("直连") == "直连" and sr.L("不存在的词") == "不存在的词")
        check("中文下 action_cn 是中文", sr.action_cn("direct") == "直连" and sr.action_cn(None) == "智能（默认）")
        sr.LANG[0] = "en"
        check("英文下 L 查表", sr.L("直连") == "Direct" and sr.L("一键体检") == "Health Check")
        check("英文下未知词退回原文", sr.L("不存在的词") == "不存在的词")
        tpl = sr.L("已是最新版本（v%s）")
        check("英文下带占位符模板可格式化", tpl == "You're up to date (v%s)" and tpl % "2.2" == "You're up to date (v2.2)", tpl)
        check("英文下 action_cn 是英文", sr.action_cn("proxy") == "Proxy" and sr.action_cn(None) == "Smart (default)")
        check("英文下 node_summary 空节点提示", sr.node_summary({}) == "No node configured", sr.node_summary({}))
        sr.RULES.clear()
        sr.RULES.update({"core": {"enabled": False}, "upstream": {"enabled": False}})
        check("英文下 upstream_text 本地化",
              sr.upstream_text() == "Upstream disabled (proxy traffic goes direct)", sr.upstream_text())
        sr.RULES.clear()
        sr.RULES.update({"core": {"enabled": False}, "upstream": {"enabled": True, "mode": "auto"},
                         "upstream_text_test": 1})
        check("英文下 core_status_text 本地化", sr.core_status_text() == "Multi-Sub disabled", sr.core_status_text())
    finally:
        sr.LANG[0] = old
        sr.RULES.clear()
        sr.RULES.update(saved)


def _make_range_server(payload, support_range=True):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            rng = self.headers.get("Range")
            if support_range and rng and rng.startswith("bytes="):
                st, _, en = rng[6:].partition("-")
                st = int(st) if st else 0
                en = int(en) if en else len(payload) - 1
                en = min(en, len(payload) - 1)
                part = payload[st:en + 1]
                self.send_response(206)
                self.send_header("Content-Range", "bytes %d-%d/%d" % (st, en, len(payload)))
                self.send_header("Content-Length", str(len(part)))
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                self.wfile.write(part)
            else:
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                if support_range:
                    self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                self.wfile.write(payload)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_smart_download():
    print("== 下载加速：智能选路 + 多连接分段 ==")
    import shutil
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="sr_dl_"))
    payload = b"SmartRoute-download-test-" * 45000        # ~1.2 MB
    saved_rules = json.loads(json.dumps(sr.RULES))
    old_eng = sr.RULES_ENGINE
    old_require_https = sr._require_https_url

    # 测试下载器的分段/回退逻辑使用本机 HTTP 服务；生产更新 URL 仍强制 HTTPS。
    def _allow_loopback_http(url, label="更新地址"):
        parsed = sr.urlparse(str(url or "").strip())
        if (parsed.scheme.lower() == "http" and parsed.hostname
                and not parsed.username and not parsed.password):
            try:
                if sr.ipaddress.ip_address(parsed.hostname).is_loopback:
                    return parsed
            except ValueError:
                if parsed.hostname.lower() == "localhost":
                    return parsed
        return old_require_https(url, label)

    class _FakeEng:
        def decide(self, proc, host):
            return ("proxy", "x") if host.endswith("github.com") else ("direct", "x")
    try:
        sr._require_https_url = _allow_loopback_http
        sr.RULES_ENGINE = _FakeEng()
        check("选路：海外域名 → 走代理", sr._route_for_url("https://github.com/a/b.exe") == "proxy")
        check("选路：国内域名 → 直连", sr._route_for_url("https://www.baidu.com/a.exe") == "direct")
        check("选路：本机地址 → 直连", sr._route_for_url("http://127.0.0.1:1/a.exe") == "direct")
        sr.RULES_ENGINE = old_eng

        srv, port = _make_range_server(payload, support_range=True)
        dest = tmp / "a.bin"
        seen = []
        res = sr.smart_download("http://127.0.0.1:%d/a.bin" % port, str(dest), parts=4,
                                progress=lambda d, t, r, n: seen.append((d, t, r, n)))
        srv.shutdown()
        srv.server_close()
        check("分段下载成功", bool(res["ok"]) and dest.exists(), str(res))
        check("内容与原始一致", dest.exists() and dest.read_bytes() == payload)
        check("真的走了多连接分段", res.get("parts") == 4, str(res.get("parts")))
        check("进度回调上报到 100%", bool(seen) and seen[-1][0] == len(payload), str(seen[-1:]))
        check("选路为直连（本机）", res.get("route") == "direct", str(res.get("route")))

        srv2, port2 = _make_range_server(payload, support_range=False)
        dest2 = tmp / "b.bin"
        res2 = sr.smart_download("http://127.0.0.1:%d/b.bin" % port2, str(dest2), parts=4)
        srv2.shutdown()
        srv2.server_close()
        check("不支持 Range 时单连接流式下载",
              bool(res2["ok"]) and dest2.read_bytes() == payload and res2["parts"] == 1, str(res2))

        res3 = sr.smart_download("http://127.0.0.1:1/none.bin", str(tmp / "c.bin"))
        check("连不上 → 返回失败不抛异常", res3["ok"] is False and bool(res3["err"]), str(res3))
    finally:
        sr.RULES.clear()
        sr.RULES.update(saved_rules)
        sr.RULES_ENGINE = old_eng
        sr._require_https_url = old_require_https
        shutil.rmtree(str(tmp), ignore_errors=True)


def test_self_loop_guard_and_empty_body_length():
    print("== 防代理自回环 + 空请求体 Content-Length ==")
    import io
    import time as _time
    from email.message import Message

    saved_port = sr.PROXY_PORT
    saved_rules = json.loads(json.dumps(sr.RULES))
    try:
        sr.PROXY_PORT = 8899
        sr.RULES.clear()
        sr.RULES.update({"core": {"enabled": False}, "dns": {"safe": False}})

        check("回环 IP + 自身 HTTP 端口 → 拦截", sr._self_loop_blocked("127.0.0.1", 8899))
        check("localhost + 自身 PAC 端口 → 拦截", sr._self_loop_blocked("localhost", 8765))
        check("IPv6 回环 + 自身 HTTP 端口 → 拦截", sr._self_loop_blocked("::1", 8899))
        check("外网 IP 同端口 → 放行", not sr._self_loop_blocked("1.1.1.1", 8899))
        check("外网域名 + 普通端口 → 放行", not sr._self_loop_blocked("example.com", 443))

        # 真实起一个代理端口：origin-form 访问自己必须 403，而不是递归转发给自己
        srv = sr.ProxyServer(("127.0.0.1", 0), sr.ProxyHandler)
        port = srv.server_address[1]
        sr.PROXY_PORT = port
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        before = threading.active_count()
        c = socket.create_connection(("127.0.0.1", port), timeout=3)
        c.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n" % port)
        resp = b""
        c.settimeout(3)
        try:
            while True:
                part = c.recv(4096)
                if not part:
                    break
                resp += part
        except Exception:
            pass
        c.close()
        _time.sleep(0.3)
        after = threading.active_count()
        srv.shutdown()
        srv.server_close()
        sr.PROXY_PORT = 8899
        check("访问自身端口返回 403 而不是递归回环",
              resp.startswith(b"HTTP/1.1 403")
              and "拒绝转发到本程序自己的监听端口".encode("utf-8") in resp,
              repr(resp[:80]))
        check("单次自回环请求不会制造线程爆炸", after - before <= 3,
              "%d → %d" % (before, after))

        # 空 body 的 POST 也要带 Content-Length: 0，否则部分上游/源站回 411
        class _T:
            def __init__(self):
                self.sent = b""
                self.reads = [b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", b""]

            def sendall(self, data):
                self.sent += data

            def recv(self, n):
                return self.reads.pop(0) if self.reads else b""

            def close(self):
                pass

        class _C:
            def sendall(self, data):
                pass

        saved = (sr.get_upstream, sr.leak_blocked, sr._upstream_auth,
                 sr.RULES_ENGINE, sr._connect_upstream)
        try:
            t = _T()
            sr.get_upstream = lambda: ("127.0.0.1", 8080, "socks")
            sr.leak_blocked = lambda: False
            sr._connect_upstream = lambda up, host, port: t
            sr.RULES_ENGINE = type("_Eng", (), {"decide": lambda self, p, h: ("proxy", "test")})()
            h = sr.ProxyHandler.__new__(sr.ProxyHandler)
            h.headers = Message()
            h.headers["Host"] = "example.com"
            h.headers["Content-Length"] = "0"
            h.path = "http://example.com/api"
            h.command = "POST"
            h.rfile = io.BytesIO(b"")
            h.client_address = ("127.0.0.1", 12399)
            h.connection = _C()
            h.close_connection = False
            h._client_proc = lambda: "test.exe"
            h._plain_http()
            wire = t.sent.decode("iso-8859-1", "ignore")
            check("空 body 的 POST 仍转发 Content-Length: 0",
                  "Content-Length: 0\r\n" in wire, wire[:200])
        finally:
            (sr.get_upstream, sr.leak_blocked, sr._upstream_auth,
             sr.RULES_ENGINE, sr._connect_upstream) = saved
    finally:
        sr.PROXY_PORT = saved_port
        sr.RULES.clear()
        sr.RULES.update(saved_rules)


def test_node_switch_mutex():
    print("== 节点切换互斥锁 ==")
    import time as _time
    lock = getattr(sr, "_NODE_SWITCH_LOCK", None)
    check("提供独立的 _NODE_SWITCH_LOCK", lock is not None)
    if lock is not None:
        check("节点切换锁与 _CORE_LOCK 不是同一把锁", lock is not sr._CORE_LOCK)
        check("节点切换锁不可重入（Lock，不是 RLock）",
              type(lock) is type(threading.Lock()))

    names = ("core_cfg", "pool_nodes", "_precheck_nodes", "_current_key",
             "core_running", "start_core", "test_core", "stop_core",
             "_fallback_subscriptions", "save_rules_quiet", "notify_ui", "log")
    saved = {n: getattr(sr, n) for n in names}
    c = {"node": {"host": "n0.example", "port": 443, "proto": "vmess"},
         "pool_idx": 0, "enabled": True,
         "pool": [{"host": "n1.example", "port": 443, "proto": "vmess"},
                  {"host": "n2.example", "port": 443, "proto": "vmess"}],
         "pool_url": "", "last_fetch": 0, "sub_url": "", "link": ""}
    entered = threading.Event()
    release = threading.Event()
    calls = []
    try:
        sr.core_cfg = lambda: c
        sr.pool_nodes = lambda: list(c["pool"])
        sr._precheck_nodes = lambda nodes: [True] * len(nodes)
        sr._current_key = lambda: None
        sr.core_running = lambda: True

        def start(node):
            calls.append(node.get("host"))
            entered.set()
            release.wait(2)
            return True
        sr.start_core = start
        sr.test_core = lambda: (True, "ok")
        sr.stop_core = lambda: None
        sr._fallback_subscriptions = lambda: False
        sr.save_rules_quiet = lambda: None
        sr.notify_ui = lambda: None
        sr.log = lambda *a, **k: None

        res_a = []

        def run_a():
            res_a.append(sr.switch_node("并发A", manual_index=1))
        ta = threading.Thread(target=run_a)
        ta.start()
        entered.wait(2)
        t0 = _time.monotonic()
        res_b = sr.switch_node("并发B", manual_index=0)
        dt = _time.monotonic() - t0
        check("持锁切换期间另一线程调用立即跳过、不排队（不同时执行两个切换）",
              res_b is False and dt < 0.5 and calls == ["n2.example"],
              "res=%s dt=%.3f calls=%s" % (res_b, dt, calls))
        release.set()
        ta.join(3)
        check("持锁线程正常完成切换",
              res_a == [True] and c["node"].get("host") == "n2.example"
              and c["pool_idx"] == 1 and calls == ["n2.example"],
              "res=%s node=%s idx=%s calls=%s" % (res_a, c["node"], c["pool_idx"], calls))

        # 上一次结束后锁已释放，可继续切换
        ok = sr.switch_node("串行切换", manual_index=0)
        check("前一次切换结束后锁已释放，后续切换可执行",
              ok is True and c["node"].get("host") == "n1.example" and calls[-1] == "n1.example",
              "ok=%s node=%s calls=%s" % (ok, c["node"].get("host"), calls))

        # 锁被占用时（哪怕同线程）再次 switch_node：直接跳过、不死锁、不递归
        if lock is not None:
            got = lock.acquire(blocking=False)
            t1 = _time.monotonic()
            rec = sr.switch_node("递归切换")
            dt2 = _time.monotonic() - t1
            if got:
                lock.release()
            check("持锁时再次调用 switch_node 直接返回 False（不递归、不阻塞）",
                  got and rec is False and dt2 < 0.3, "got=%s rec=%s dt=%.3f" % (got, rec, dt2))

        # 切换全部失败回滚也要在锁内完成，结束后锁仍能正常释放
        calls[:] = []

        def start_fail(node):
            calls.append(node.get("host"))
            return True
        sr.start_core = start_fail
        sr.test_core = lambda: (False, "node rejected")
        sr._current_key = lambda: ("n2.example", 443)
        c["node"] = {"host": "orig.example", "port": 443, "proto": "vmess"}
        c["pool_idx"] = 0
        ok_fail = sr.switch_node("全部失败", manual_index=1)
        if lock is not None:
            released = lock.acquire(blocking=False)
            if released:
                lock.release()
        else:
            released = True
        check("候选全部失败时回滚原节点并释放锁",
              ok_fail is False and c["node"].get("host") == "orig.example" and released,
              "ok=%s node=%s released=%s calls=%s" % (ok_fail, c["node"].get("host"), released, calls))
    finally:
        if lock is not None:
            try:
                if lock.locked():
                    lock.release()
            except Exception:
                pass
        for n, v in saved.items():
            setattr(sr, n, v)

def test_doh_multi_record_and_conservative_split():
    print("== DoH 多记录与保守分流 ==")
    import time as _time
    q = sr._doh_build_query("multi.example", 1)
    ans = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("180.101.50.242")
           + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("8.8.8.8")
           + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("180.101.50.242"))
    resp = struct.pack(">HHHHHH", 0, 0x8180, 1, 3, 0, 0) + q[12:] + ans
    all_ips = sr._doh_parse_all(resp, 1)
    check("_doh_parse_all 返回全部去重后的 A 记录",
          all_ips == ["180.101.50.242", "8.8.8.8"], str(all_ips))
    check("_doh_parse 保持旧接口返回第一条",
          sr._doh_parse(resp, 1) == "180.101.50.242", str(sr._doh_parse(resp, 1)))

    q6 = sr._doh_build_query("multi.example", 28)
    ans6 = (b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "2400:3200::1")
            + b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "2606:4700::1"))
    resp6 = struct.pack(">HHHHHH", 0, 0x8180, 1, 2, 0, 0) + q6[12:] + ans6
    check("_doh_parse_all 返回多条 AAAA 记录",
          sr._doh_parse_all(resp6, 28) == ["2400:3200::1", "2606:4700::1"],
          str(sr._doh_parse_all(resp6, 28)))

    saved_ex_all, saved_fail = sr._doh_exchange_all, sr._DOH_FAIL[0]
    try:
        calls = []
        fake = {1: ["180.101.50.242"], 28: ["2400:3200::1"]}
        sr._DOH_FAIL[0] = 0
        sr._doh_exchange_all = lambda host, qtype, cfg, timeout=3.5: (calls.append(qtype) or fake[qtype])
        cfg = {"server": "https://1.1.1.1/dns-query", "via_proxy": False}
        got = sr._doh_resolve_all("both.example", cfg)
        check("_doh_resolve_all 同时查询 A/AAAA 并合并结果",
              got == ["180.101.50.242", "2400:3200::1"] and calls == [1, 28],
              "%s %s" % (got, calls))

        def flaky(host, qtype, cfg, timeout=3.5):
            if qtype == 28:
                raise RuntimeError("AAAA failed")
            return ["180.101.50.242"]
        sr._doh_exchange_all = flaky
        check("任一类型 DoH 查询失败时返回空（记录集不完整→保守代理）",
              sr._doh_resolve_all("half.example", cfg) == [])

        def both_fail(host, qtype, cfg, timeout=3.5):
            raise RuntimeError("doh down")
        sr._DOH_FAIL[0] = 0
        sr._doh_exchange_all = both_fail
        check("A/AAAA 都失败返回空并进入冷却",
              sr._doh_resolve_all("down.example", cfg) == [] and sr._DOH_FAIL[0] > _time.time())
        calls2 = []
        sr._doh_exchange_all = lambda *a, **k: (calls2.append(a) or [])
        sr._doh_resolve_all("cool.example", cfg)
        check("DoH 冷却期内不发起查询", not calls2, str(calls2))
    finally:
        sr._doh_exchange_all, sr._DOH_FAIL[0] = saved_ex_all, saved_fail

    saved_res_all = sr._doh_resolve_all
    try:
        rules = {"process_rules": {}, "domain_rules": [], "dns": {"safe": True}}

        def decide_for(ips, host="cdn.example", rules_=None):
            sr._doh_resolve_all = lambda h, cfg=None, timeout=3.5: list(ips)
            eng = sr.RuleEngine(rules_ or rules)
            return eng.decide("chrome.exe", host)

        a, why = decide_for(["180.101.50.242", "114.114.114.114"])
        check("全部 A 记录都是国内地址 → 直连", a == "direct", "%s %s" % (a, why))
        a, why = decide_for(["180.101.50.242", "8.8.8.8"])
        check("多记录中任意一条属于境外 → 代理", a == "proxy", "%s %s" % (a, why))
        a, why = decide_for(["2400:3200::1", "2606:4700::1"])
        check("AAAA 含境外地址 → 代理", a == "proxy", "%s %s" % (a, why))
        a, why = decide_for(["2400:3200::1", "2408:8000::1"])
        check("AAAA 全部为国内地址 → 直连", a == "direct", "%s %s" % (a, why))
        a, why = decide_for([])
        check("安全 DNS 解析为空/失败 → 默认代理", a == "proxy", "%s %s" % (a, why))
        a, why = decide_for([], host="www.gov.cn")
        check("安全 DNS 解析失败时 .cn 也不回退直连", a == "proxy", "%s %s" % (a, why))
        a, why = decide_for(["not-an-ip"])
        check("无法分类的记录 → 保守代理", a == "proxy", "%s %s" % (a, why))

        rules_rule = {"process_rules": {}, "dns": {"safe": True},
                      "domain_rules": [{"suffix": "cdn.example", "action": "direct"}]}

        def forbidden_resolve(*a, **k):
            raise AssertionError("domain rule must short-circuit DNS")
        sr._doh_resolve_all = forbidden_resolve
        eng_rule = sr.RuleEngine(rules_rule)
        a, why = eng_rule.decide("chrome.exe", "cdn.example")
        check("显式域名规则优先于多记录判定（且不触发解析）",
              a == "direct" and "域名规则" in why, "%s %s" % (a, why))
    finally:
        sr._doh_resolve_all = saved_res_all

    saved_gai = sr.socket.getaddrinfo
    try:
        def gai_mixed(host, port, fam=0, *a, **k):
            if fam == socket.AF_INET:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("180.101.50.242", 0)),
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))]
            return []
        sr.socket.getaddrinfo = gai_mixed
        eng = sr.RuleEngine({"process_rules": {}, "domain_rules": []})
        a, why = eng.decide("chrome.exe", "mixed.example")
        check("非安全 DNS 多 A 记录含境外地址 → 代理", a == "proxy", "%s %s" % (a, why))

        def gai_cn(host, port, fam=0, *a, **k):
            if fam == socket.AF_INET:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("180.101.50.242", 0)),
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("180.101.50.241", 0))]
            return []
        sr.socket.getaddrinfo = gai_cn
        eng2 = sr.RuleEngine({"process_rules": {}, "domain_rules": []})
        a, why = eng2.decide("chrome.exe", "cn-cdn.example")
        check("非安全 DNS 多 A 记录全部国内 → 直连", a == "direct", "%s %s" % (a, why))
    finally:
        sr.socket.getaddrinfo = saved_gai


def test_safe_dns_no_leak():
    print("== 安全 DNS 不泄漏系统 DNS ==")
    saved_gai = sr.socket.getaddrinfo
    saved_res_all = getattr(sr, "_doh_resolve_all", None)
    saved_res_one = getattr(sr, "_doh_resolve", None)
    saved_rules = json.loads(json.dumps(sr.RULES))
    saved_engine = sr.RULES_ENGINE
    saved_port = sr.PROXY_PORT
    sys_calls = []
    try:
        def trap_gai(*a, **k):
            sys_calls.append(a)
            raise AssertionError("system DNS must not be called")
        sr.socket.getaddrinfo = trap_gai
        sr._doh_resolve_all = lambda host, cfg=None, timeout=3.5: ["20.205.243.166"]
        sr._doh_resolve = lambda host, cfg=None, timeout=3.5: "20.205.243.166"
        eng = sr.RuleEngine({"process_rules": {}, "domain_rules": [], "dns": {"safe": True}})
        a, why = eng.decide("chrome.exe", "github.com")
        check("安全 DNS 下判定代理域名不触发系统 DNS",
              a == "proxy" and not sys_calls, "%s %s sys=%s" % (a, why, sys_calls))

        called = []
        sr._doh_resolve_all = lambda *a, **k: (called.append(1) or [])
        sr._doh_resolve = lambda *a, **k: (called.append(1) or None)
        eng_rule = sr.RuleEngine({"process_rules": {}, "dns": {"safe": True},
                                  "domain_rules": [{"suffix": "blocked.example", "action": "proxy"}]})
        a, why = eng_rule.decide("chrome.exe", "api.blocked.example")
        check("显式代理域名规则不触发任何 DNS 解析",
              a == "proxy" and "域名规则" in why and not called and not sys_calls,
              "%s %s doh=%s sys=%s" % (a, why, called, sys_calls))

        sr._doh_resolve_all = lambda *a, **k: []
        sr._doh_resolve = lambda *a, **k: None
        eng2 = sr.RuleEngine({"process_rules": {}, "domain_rules": [], "dns": {"safe": True}})
        a, why = eng2.decide("chrome.exe", "www.example.cn")
        check("安全 DNS 失败默认代理且不调用系统 DNS",
              a == "proxy" and not sys_calls, "%s %s sys=%s" % (a, why, sys_calls))

        # 自回环判断在安全 DNS 模式下同样只走 DoH
        sr.PROXY_PORT = 8899
        sr.RULES.clear()
        sr.RULES.update({"dns": {"safe": True}})
        sr._doh_resolve_all = lambda *a, **k: ["127.0.0.1"]
        sr._doh_resolve = lambda *a, **k: "127.0.0.1"
        sr.RULES_ENGINE = sr.RuleEngine({"process_rules": {}, "domain_rules": [], "dns": {"safe": True}})
        blocked = sr._self_loop_blocked("loopback-alias.example", 8899)
        check("安全 DNS 下回环域名判断走 DoH，不触发系统 DNS",
              blocked and not sys_calls, "blocked=%s sys=%s" % (blocked, sys_calls))
    finally:
        sr.socket.getaddrinfo = saved_gai
        if saved_res_all is not None:
            sr._doh_resolve_all = saved_res_all
        if saved_res_one is not None:
            sr._doh_resolve = saved_res_one
        sr.RULES.clear()
        sr.RULES.update(saved_rules)
        sr.RULES_ENGINE = saved_engine
        sr.PROXY_PORT = saved_port

def test_pump_long_connection_and_half_close():
    print("== 长连接空闲超时 / Keepalive / 半关闭 ==")
    import time as _time
    idle_default = getattr(sr, "PUMP_IDLE_TIMEOUT", None)
    grace_default = getattr(sr, "PUMP_HALF_CLOSE_GRACE", None)
    check("默认空闲超时在 30～60 分钟之间",
          isinstance(idle_default, (int, float)) and 1800 <= idle_default <= 3600, str(idle_default))
    check("半关闭宽限期在 5～10 秒之间",
          isinstance(grace_default, (int, float)) and 5 <= grace_default <= 10, str(grace_default))

    def recv_exact(sock, n, timeout=2.0):
        sock.settimeout(timeout)
        buf = b""
        while len(buf) < n:
            part = sock.recv(n - len(buf))
            if not part:
                break
            buf += part
        return buf

    conn_before = sr.TRAFFIC["conn"]

    # 0) 真实的 _pump 必须给隧道两端 socket 开 SO_KEEPALIVE
    keep_a1, keep_a2 = socket.socketpair()
    keep_b1, keep_b2 = socket.socketpair()
    tka = threading.Thread(target=sr._pump, args=(keep_a2, keep_b2), daemon=True)
    tka.start()
    _time.sleep(0.1)
    try:
        ka_ok = (keep_a2.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) == 1
                 and keep_b2.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) == 1)
    except Exception:
        ka_ok = False
    keep_a1.close()
    keep_b1.close()
    tka.join(2.0)
    for ks in (keep_a1, keep_a2, keep_b1, keep_b2):
        try:
            ks.close()
        except Exception:
            pass
    check("_pump 为隧道两端开启 SO_KEEPALIVE", ka_ok)
    check("keepalive 测试后连接计数归还", sr.TRAFFIC["conn"] == conn_before,
          "%s → %s" % (conn_before, sr.TRAFFIC["conn"]))

    if not (isinstance(idle_default, (int, float)) and isinstance(grace_default, (int, float))):
        return
    saved = (sr.PUMP_IDLE_TIMEOUT, sr.PUMP_HALF_CLOSE_GRACE, sr.PUMP_POLL)
    try:
        # 1) 空闲未超时保持连接；超过整体空闲上限自动断开，线程与计数正确回收
        sr.PUMP_IDLE_TIMEOUT, sr.PUMP_HALF_CLOSE_GRACE, sr.PUMP_POLL = 0.8, 0.25, 0.05
        a1, a2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        t = threading.Thread(target=sr._pump, args=(a2, b2), daemon=True)
        t.start()
        _time.sleep(0.35)          # 空闲但未到 0.8s：必须还活着
        a1.sendall(b"ping-ssh")
        check("空闲未超时前连接存活且正向转发正常",
              recv_exact(b1, 8, 2.0) == b"ping-ssh", "idle-killed-too-early")
        b1.sendall(b"pong")
        check("反向转发正常", recv_exact(a1, 4, 2.0) == b"pong")
        t.join(3.0)
        check("整体空闲超过上限后自动断开并回收线程", not t.is_alive(), "alive=%s" % t.is_alive())
        check("空闲断开后连接计数归还", sr.TRAFFIC["conn"] == conn_before,
              "%s → %s" % (conn_before, sr.TRAFFIC["conn"]))
        a1.close(); b1.close()

        # 2) 单向正常 EOF（半关闭）：另一方向继续可用，且跨过异常宽限期仍不被误杀
        sr.PUMP_IDLE_TIMEOUT, sr.PUMP_HALF_CLOSE_GRACE, sr.PUMP_POLL = 5.0, 0.25, 0.05
        a1, a2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        t = threading.Thread(target=sr._pump, args=(a2, b2), daemon=True)
        t.start()
        a1.sendall(b"request")
        a1.shutdown(socket.SHUT_WR)
        got_req = recv_exact(b1, 7, 2.0)
        got_eof = recv_exact(b1, 1, 2.0)
        check("客户端单向 EOF 后数据与 FIN 都传给上游", got_req == b"request" and got_eof == b"",
              "%r %r" % (got_req, got_eof))
        _time.sleep(0.5)           # 超过 0.25s 宽限期，证明正常半关闭没有宽限误杀
        b1.sendall(b"late-response")
        check("单向 EOF 后（超过宽限期）反向仍可传输长响应",
              recv_exact(a1, 13, 2.0) == b"late-response", "half-close killed early")
        check("半关闭期间发送线程仍存活", t.is_alive())
        b1.shutdown(socket.SHUT_WR)
        t.join(2.0)
        check("双向 EOF 后隧道正常结束", not t.is_alive())
        a1.close(); b1.close()
        check("半关闭测试后连接计数归还", sr.TRAFFIC["conn"] == conn_before,
              "%s → %s" % (conn_before, sr.TRAFFIC["conn"]))

        # 3) 单向发送异常：另一方向获得宽限期排空在途数据，随后关闭双端
        class _SendFailSock:
            def __init__(self, inner):
                self._inner = inner
                self.closed = False

            def fileno(self):
                return self._inner.fileno()

            def settimeout(self, t):
                return self._inner.settimeout(t)

            def setsockopt(self, *a, **k):
                return self._inner.setsockopt(*a, **k)

            def recv(self, n):
                return self._inner.recv(n)

            def sendall(self, data):
                raise OSError("send side broken")

            def shutdown(self, how=0):
                return self._inner.shutdown(how)

            def close(self):
                self.closed = True
                return self._inner.close()

        sr.PUMP_IDLE_TIMEOUT, sr.PUMP_HALF_CLOSE_GRACE, sr.PUMP_POLL = 10.0, 0.35, 0.05
        a1, a2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        wb2 = _SendFailSock(b2)
        t = threading.Thread(target=sr._pump, args=(a2, wb2), daemon=True)
        t0 = _time.monotonic()
        t.start()
        a1.sendall(b"boom")        # a2→wb2 发送失败，进入宽限期
        _time.sleep(0.05)
        b1.sendall(b"drain-ok")    # 另一方向在宽限期内仍应正常送达
        check("单向异常后另一方向在宽限期内仍能传输",
              recv_exact(a1, 8, 1.0) == b"drain-ok", "grace did not keep other direction")
        check("异常后不会立刻硬拆连接", t.is_alive())
        t.join(2.0)
        elapsed = _time.monotonic() - t0
        check("宽限期结束后关闭双端并回收线程",
              not t.is_alive() and wb2.closed and 0.25 <= elapsed < 2.0,
              "alive=%s closed=%s elapsed=%.2f" % (t.is_alive(), wb2.closed, elapsed))
        a1.close(); b1.close()
        check("异常路径后连接计数归还", sr.TRAFFIC["conn"] == conn_before,
              "%s → %s" % (conn_before, sr.TRAFFIC["conn"]))
    finally:
        sr.PUMP_IDLE_TIMEOUT, sr.PUMP_HALF_CLOSE_GRACE, sr.PUMP_POLL = saved

def test_state_atomic_write():
    print("== 状态文件原子写入 ==")
    import os as _os
    path = Path(sr.STATE_PATH)
    old = path.read_bytes() if path.exists() else None
    try:
        sr.save_state({"last_good": "1.1.1.1", "n": 1})
        check("save_state 写入可读 JSON",
              json.loads(path.read_text(encoding="utf-8")) == {"last_good": "1.1.1.1", "n": 1})
        tmp_left = [p.name for p in path.parent.glob("*.tmp")]
        check("成功写入后不残留临时文件", not tmp_left, str(tmp_left))

        orig_replace = _os.replace

        def boom(src, dst):
            raise OSError("simulated interruption before replace")
        _os.replace = boom
        try:
            sr.save_state({"last_good": "2.2.2.2", "n": 2})
        finally:
            _os.replace = orig_replace
        after = json.loads(path.read_text(encoding="utf-8"))
        check("replace 前中断时旧状态文件保持完整（不被截断/覆盖）",
              after == {"last_good": "1.1.1.1", "n": 1}, str(after))
        tmp_left = [p.name for p in path.parent.glob("*.tmp")]
        check("失败路径清理临时文件", not tmp_left, str(tmp_left))
    finally:
        if old is None:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        else:
            path.write_bytes(old)


def test_pid_lookup_cache_fix():
    print("== PID 定位校验（无陈旧缓存 + 双端口精确匹配） ==")
    match = getattr(sr, "_match_client_pid", None)
    check("提供 PID 精确匹配辅助函数 _match_client_pid", callable(match))
    if callable(match):
        rows = [(5555, 9999, 4242),        # 同 client_port 但连的是别的端口 → 诱饵
                (60000, 8899, 1111),       # 精确双端口匹配
                (60000, 8899, 2222)]       # 本进程自己
        check("只接受 local_port 与 remote_port 同时匹配的其他进程",
              match(rows, 60000, 8899, 2222) == 1111, str(match(rows, 60000, 8899, 2222)))
        check("仅单边端口相同的诱饵行不会被误认",
              match([(60000, 8888, 3333)], 60000, 8899, 2222) == 0)
        check("本进程 PID 被排除", match([(60000, 8899, 2222)], 60000, 8899, 2222) == 0)

    lookup = getattr(sr, "_lookup_pid_in_tcp_table", None)
    if sr.IS_WIN and callable(lookup):
        saved_lookup = sr._lookup_pid_in_tcp_table
        seq = [1111, 2222]
        calls = []
        try:
            sr._lookup_pid_in_tcp_table = lambda cp, pp: (calls.append((cp, pp)) or seq.pop(0))
            p1 = sr.find_pid_for_client(60000, 8899)
            p2 = sr.find_pid_for_client(60000, 8899)
            check("相邻两次查询同一客户端端口都回到当前 TCP 表（无 3 秒陈旧缓存）",
                  p1 == 1111 and p2 == 2222 and len(calls) == 2,
                  "p1=%s p2=%s calls=%s" % (p1, p2, calls))
        finally:
            sr._lookup_pid_in_tcp_table = saved_lookup

        # 真实子进程验证：反查到的是发起连接的那个进程
        import subprocess
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        child = None
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(4)
            listen_port = srv.getsockname()[1]
            code = ("import socket,sys,time\n"
                    "s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=3)\n"
                    "s.sendall(str(s.getsockname()[1]).encode())\n"
                    "time.sleep(10)\n")
            child = subprocess.Popen([sys.executable, "-c", code, str(listen_port)],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
            conn, _addr = srv.accept()
            client_port = int(conn.recv(16).decode())
            conn.close()
            pid = sr.find_pid_for_client(client_port, listen_port)
            check("真实子进程连接按客户端端口精确反查到子进程 PID",
                  pid == child.pid, "got=%s expect=%s client_port=%s" % (pid, child.pid, client_port))
        except Exception as e:
            check("真实子进程 PID 反查", False, repr(e))
        finally:
            try:
                srv.close()
            except Exception:
                pass
            if child is not None:
                try:
                    child.kill()
                    child.wait(3)
                except Exception:
                    pass


def test_websocket_upgrade_forwarding():
    print("== 明文 ws:// Upgrade 转发与双向隧道 ==")
    import socketserver
    import time as _time
    seen = []

    class _WsOrigin(socketserver.BaseRequestHandler):
        def handle(self):
            s = self.request
            s.settimeout(4)
            buf = b""
            try:
                while b"\r\n\r\n" not in buf and len(buf) < 65536:
                    chunk = s.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
            except Exception:
                return
            head_text = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
            seen.append(head_text)
            low = "\r\n" + head_text.lower()
            first = head_text.lower().split("\r\n", 1)[0]
            if "/reject" in first:
                body = b"upgrade refused"
                s.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
                return
            if "\r\nupgrade: websocket" not in low or "connection: upgrade" not in low:
                s.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            s.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            while True:
                try:
                    data = s.recv(4096)
                except Exception:
                    break
                if not data:
                    break
                s.sendall(b"echo:" + data)

    class _WsServer(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    origin = _WsServer(("127.0.0.1", 0), _WsOrigin)
    origin_port = origin.server_address[1]
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    saved_port = sr.PROXY_PORT
    saved_rules = json.loads(json.dumps(sr.RULES))
    saved_engine = sr.RULES_ENGINE
    srv = sr.ProxyServer(("127.0.0.1", 0), sr.ProxyHandler)
    port = srv.server_address[1]
    sr.PROXY_PORT = port
    sr.RULES.clear()
    sr.RULES.update({"core": {"enabled": False}, "upstream": {"enabled": False},
                     "dns": {"safe": False}})
    sr.RULES_ENGINE = sr.RuleEngine({"process_rules": {}, "domain_rules": []})
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def recv_until(sock, marker, timeout=3.0):
        buf = b""
        deadline = _time.monotonic() + timeout
        while marker not in buf and _time.monotonic() < deadline:
            try:
                part = sock.recv(4096)
            except socket.timeout:
                break
            if not part:
                break
            buf += part
        return buf

    try:
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=3)
            c.settimeout(3)
            c.sendall(("GET http://127.0.0.1:%d/ws HTTP/1.1\r\n"
                       "Host: 127.0.0.1:%d\r\n"
                       "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                       "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                       % (origin_port, origin_port)).encode())
            head = recv_until(c, b"\r\n\r\n", 3.0)
            check("代理保留 Upgrade/Connection 头并收到 101",
                  head.startswith(b"HTTP/1.1 101") and seen
                  and "upgrade: websocket" in seen[-1].lower(),
                  "resp=%r seen=%r" % (head[:80], (seen[-1][:120] if seen else None)))
            c.sendall(b"ping-1")
            got = recv_until(c, b"echo:ping-1", 3.0)
            check("101 后客户端→目标方向帧可达（目标回显）", b"echo:ping-1" in got, repr(got))
            c.sendall(b"ping-2")
            got2 = recv_until(c, b"echo:ping-2", 3.0)
            check("101 后双向帧持续可用", b"echo:ping-2" in got2, repr(got2))
            c.shutdown(socket.SHUT_WR)
            tail = b""
            deadline = _time.monotonic() + 3
            while _time.monotonic() < deadline:
                try:
                    part = c.recv(4096)
                except socket.timeout:
                    break
                if not part:
                    break
                tail += part
            c.close()
            check("客户端半关闭后目标关闭，隧道正常收尾", tail == b"", repr(tail))
        except Exception as e:
            check("明文 ws:// Upgrade 转发流程", False, repr(e))

        try:
            c2 = socket.create_connection(("127.0.0.1", port), timeout=3)
            c2.settimeout(3)
            c2.sendall(("GET http://127.0.0.1:%d/reject HTTP/1.1\r\n"
                        "Host: 127.0.0.1:%d\r\n"
                        "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                        % (origin_port, origin_port)).encode())
            resp2 = b""
            deadline = _time.monotonic() + 3
            while _time.monotonic() < deadline:
                try:
                    part = c2.recv(4096)
                except socket.timeout:
                    break
                if not part:
                    break
                resp2 += part
            c2.close()
            check("目标拒绝升级（非 101）时错误响应完整返回客户端",
                  resp2.startswith(b"HTTP/1.1 400") and resp2.endswith(b"upgrade refused"),
                  repr(resp2[:120]))
        except Exception as e:
            check("非 101 升级拒绝响应转发", False, repr(e))
    finally:
        sr.PROXY_PORT = saved_port
        sr.RULES.clear()
        sr.RULES.update(saved_rules)
        sr.RULES_ENGINE = saved_engine
        try:
            srv.shutdown()
        except Exception:
            pass
        srv.server_close()
        try:
            origin.shutdown()
        except Exception:
            pass
        origin.server_close()


def test_own_ports_registry():
    print("== 监听端口统一登记（替代硬编码） ==")
    saved_port = sr.PROXY_PORT
    saved_srv = getattr(sr, "PROXY_SERVER", None)
    saved_socks = getattr(sr, "SOCKS_SERVER", None)
    srv = None
    reg = getattr(sr, "_register_listen_port", None)
    unreg = getattr(sr, "_unregister_listen_port", None)
    check("提供监听端口登记/注销接口", callable(reg) and callable(unreg))
    if not (callable(reg) and callable(unreg)):
        return
    try:
        sr.PROXY_PORT = 8899
        sr.PROXY_SERVER = None
        sr.SOCKS_SERVER = None
        reg(45678)
        check("登记的自定义监听端口进入 _own_ports 并参与回环防护",
              45678 in sr._own_ports() and sr._self_loop_blocked("127.0.0.1", 45678))
        unreg(45678)
        check("注销后端口从 _own_ports 移除",
              45678 not in sr._own_ports() and not sr._self_loop_blocked("127.0.0.1", 45678))

        srv = sr.ProxyServer(("127.0.0.1", 0), sr.ProxyHandler)
        real_port = srv.server_address[1]
        check("实际绑定的服务端口自动加入 _own_ports（无需硬编码）",
              real_port in sr._own_ports() and sr._self_loop_blocked("127.0.0.1", real_port),
              "port=%s own=%s" % (real_port, sorted(sr._own_ports())))
        srv.server_close()
        srv = None
        check("服务关闭后端口自动注销", real_port not in sr._own_ports(),
              "port=%s own=%s" % (real_port, sorted(sr._own_ports())))
        check("PAC 端口统一由常量提供",
              getattr(sr, "PAC_PORT", None) == 8765 and sr.PAC_PORT in sr._own_ports(),
              str(getattr(sr, "PAC_PORT", None)))
    finally:
        if srv is not None:
            try:
                srv.server_close()
            except Exception:
                pass
        sr.PROXY_PORT = saved_port
        sr.PROXY_SERVER = saved_srv
        sr.SOCKS_SERVER = saved_socks


def test_exclusive_port_and_single_instance_guard():
    print("== 独占端口绑定 / 多实例抢占防护 ==")
    import os as _os
    mixin = getattr(sr, "_ListenPortMixin", None)
    check("_ListenPortMixin 存在", mixin is not None)
    if mixin is not None:
        check("Windows 上混入类禁用 SO_REUSEADDR（避免两个进程同时绑定同一端口）",
              bool(mixin.allow_reuse_address) == (_os.name != "nt"),
              "allow_reuse_address=%r os=%s" % (mixin.allow_reuse_address, _os.name))
    busy = getattr(sr, "_startup_port_busy", None)
    check("提供启动端口占用探测 _startup_port_busy", callable(busy))
    if not callable(busy):
        return
    servers = []
    port = 0
    try:
        s1 = sr.ProxyServer(("127.0.0.1", 0), sr.ProxyHandler)
        servers.append(s1)
        port = s1.server_address[1]
        check("监听中的端口能被启动探测发现", busy(port) is True, "port=%s" % port)
        for cls, handler in ((sr.ProxyServer, sr.ProxyHandler),
                             (sr.PACServer, sr.PACHandler),
                             (sr.Socks5Server, sr.Socks5Handler)):
            err = None
            try:
                s2 = cls(("127.0.0.1", port), handler)
                servers.append(s2)
            except OSError as e:
                err = e
            check("%s 不能抢占已被占用的端口（第二实例启动即失败）" % cls.__name__,
                  err is not None, repr(err))
        # 重复绑定失败不应把第一实例登记的端口误注销
        check("抢占失败后原实例端口仍在 _own_ports", port in sr._own_ports(), str(sorted(sr._own_ports())))
    finally:
        for s in servers:
            try:
                s.server_close()
            except Exception:
                pass
    check("端口监听关闭后 _startup_port_busy 恢复 False", bool(port) and busy(port) is False, "port=%s" % port)


def test_proxy_snapshot_pollution_guard():
    print("== 系统代理快照防污染（多实例接管） ==")
    fn = getattr(sr, "_proxy_origin_values", None)
    check("提供 _proxy_origin_values 快照净化函数", callable(fn))
    if not callable(fn):
        return
    managed = {"AutoConfigURL": "http://127.0.0.1:8765/proxy.pac", "ProxyEnable": 1,
               "ProxyServer": "127.0.0.1:8899", "ProxyOverride": "localhost;127.*;192.168.*;<local>"}
    origin = fn(managed, port=8899)
    check("读到已指向本程序的代理值时按「原本未设代理」保存",
          origin.get("ProxyEnable") == 0 and origin.get("ProxyServer") is None
          and origin.get("AutoConfigURL") is None
          and origin.get("ProxyOverride") == managed["ProxyOverride"], str(origin))
    pac_only = dict(managed)
    pac_only["ProxyServer"] = None
    origin_pac = fn(pac_only, port=8899)
    check("仅 PAC 指向本程序时同样净化",
          origin_pac.get("AutoConfigURL") is None and origin_pac.get("ProxyEnable") == 0,
          str(origin_pac))
    user = {"AutoConfigURL": "https://proxy.example/pac", "ProxyEnable": 1,
            "ProxyServer": "10.0.0.1:8080", "ProxyOverride": "<local>"}
    origin_user = fn(user, port=8899)
    check("用户原有的其它代理设置原样保留", origin_user == user, str(origin_user))
    direct = {"AutoConfigURL": None, "ProxyEnable": 0, "ProxyServer": None, "ProxyOverride": "<local>"}
    check("原本就是直连时保持原样", fn(direct, port=8899) == direct, str(fn(direct, port=8899)))

    # 旧版本已经写下的污染快照：读取时自动纠正，恢复计划不能把 8899/PAC 写回注册表
    saved_path = sr.PROXY_BACKUP_PATH
    tmp = Path(tempfile.mkdtemp(prefix="sr_pollute_"))
    try:
        sr.PROXY_BACKUP_PATH = tmp / "proxy_backup.json"
        sr._save_proxy_snapshot(managed, managed["AutoConfigURL"], managed["ProxyServer"],
                                managed["ProxyOverride"])
        loaded = sr._load_proxy_snapshot()
        check("读取被污染快照时纠正为未设代理",
              loaded is not None and loaded.get("ProxyEnable") == 0
              and loaded.get("ProxyServer") is None and loaded.get("AutoConfigURL") is None,
              str(loaded))
        plan = sr._proxy_restore_plan(loaded, dict(managed), port=8899)
        check("恢复计划不会再写入 127.0.0.1:8899 / 本机 PAC",
              plan.get("ProxyServer") is None and plan.get("AutoConfigURL") is None
              and plan.get("ProxyEnable") == 0, str(plan))
    finally:
        sr.PROXY_BACKUP_PATH = saved_path
        shutil.rmtree(str(tmp), ignore_errors=True)


if __name__ == "__main__":
    for fn in (test_decide_internal, test_decide_priority, test_leak_blocked,
               test_pac, test_subscription, test_helpers, test_log_async,
               test_doh, test_doh_fail_closed_direct, test_update, test_import_export,
               test_plain_http_upstream_forwarding,
               test_http_body_framing,
               test_factory_reset_source_mode,
               test_atomic_rules_save,
               test_self_loop_guard_and_empty_body_length,
               test_node_switch_rollback_and_stale_upstream,
               test_core_match_full_node_identity,
               test_upstream_profile_tunnel_check, test_upstream_profiles, test_upstream_health_helpers, test_upstream_auth,
               test_guard_health_helpers, test_proxy_recovery_helpers, test_lang, test_smart_download,
               test_node_switch_mutex,
               test_doh_multi_record_and_conservative_split,
               test_safe_dns_no_leak,
               test_pump_long_connection_and_half_close,
               test_state_atomic_write,
               test_pid_lookup_cache_fix,
               test_websocket_upgrade_forwarding,
               test_own_ports_registry,
               test_exclusive_port_and_single_instance_guard,
               test_proxy_snapshot_pollution_guard):
        fn()
    print("\n结果：%d 通过, %d 失败" % (len(PASS), len(FAIL)))
    if FAIL:
        print("失败项：", FAIL)
    sys.exit(1 if FAIL else 0)
