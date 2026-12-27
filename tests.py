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


if __name__ == "__main__":
    for fn in (test_decide_internal, test_decide_priority, test_leak_blocked,
               test_pac, test_subscription, test_helpers, test_log_async,
               test_doh, test_doh_fail_closed_direct, test_update, test_import_export,
               test_plain_http_upstream_forwarding,
               test_http_body_framing,
               test_factory_reset_source_mode,
               test_atomic_rules_save,
               test_node_switch_rollback_and_stale_upstream,
               test_core_match_full_node_identity,
               test_upstream_profile_tunnel_check, test_upstream_profiles, test_upstream_health_helpers, test_upstream_auth,
               test_guard_health_helpers, test_proxy_recovery_helpers, test_lang, test_smart_download):
        fn()
    print("\n结果：%d 通过, %d 失败" % (len(PASS), len(FAIL)))
    if FAIL:
        print("失败项：", FAIL)
    sys.exit(1 if FAIL else 0)
