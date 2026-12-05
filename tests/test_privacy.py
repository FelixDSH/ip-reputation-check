#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_privacy.py — 隐私与凭据安全防回归测试
==========================================

覆盖：
1. 静态仓库守卫：禁止真实自用节点 IP、本机绝对路径、硬编码真实密钥混入跟踪文件。
2. 运行时代理凭据脱敏：node --save / compare / history / probe 绝不泄露 user:pass。
3. 运行时密钥脱敏：ipinfo 走 Bearer 请求头（不拼 URL query）、scamalytics/cache 错误脱敏、doctor 不打印明文密钥。
4. 隐私模式：--redact 打码 IP/DNS、--no-cache 不读写磁盘、--strict-tls 禁止明文 HTTP 与 UDP DNS。
5. 网关安全：默认拒绝 URL ?token=、日志脱敏、IPv6 缓存键规范化、Singleflight 并发合并、不透传原始上游错误。

运行： python tests/test_privacy.py
"""
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
import importlib.util
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

spec = importlib.util.spec_from_file_location("ic", os.path.join(ROOT, "scripts", "ipcheck.py"))
ic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ic)

gw_spec = importlib.util.spec_from_file_location("gw", os.path.join(ROOT, "scripts", "gateway.py"))
gw = importlib.util.module_from_spec(gw_spec)
gw_spec.loader.exec_module(gw)

import ipcheck_lib.cache as CACHE  # noqa: E402
import ipcheck_lib.cli as CLI  # noqa: E402
import ipcheck_lib.http as HTTP  # noqa: E402
import ipcheck_lib.privacy as PRIV  # noqa: E402
import ipcheck_lib.probe as PROBE  # noqa: E402
import ipcheck_lib.sources as S  # noqa: E402


class TestStaticRepoPrivacy(unittest.TestCase):
    def _walk_repo_files(self):
        out = []
        skip_dirs = {".git", "__pycache__", "build", "dist", "data", ".venv", "venv"}
        for base, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for fn in files:
                if fn.endswith((".pyc", ".pyo", ".exe", ".mmdb")):
                    continue
                p = os.path.join(base, fn)
                rel = os.path.relpath(p, ROOT).replace("\\", "/")
                if rel == "tests/test_privacy.py":
                    continue
                out.append((rel, p))
        return out

    def test_no_leaked_personal_node_ips_or_local_paths(self):
        # 严格白名单：仓库源码/示例/测试中只允许公开 DNS、RFC5737 文档段、私网/环回/DNSBL 模拟段，
        # 禁止任何真实个人或节点公网 IP 混入仓库（且不把敏感 IP 明文写进测试）
        import ipaddress
        ipv4_re = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
        allowed_exact = {
            "0.0.0.0", "1.1.1.1", "8.8.8.8", "9.9.9.9",
            "8.8.8.0", "8.8.8.255", "9.9.9.0", "9.9.9.255",
            "1.2.3.0", "1.2.3.4", "1.2.3.255",
            "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5", "6.6.6.6", "7.0.0.1", "7.7.7.7",
            "125.0.0.0",  # Chrome UA 版本号
        }
        allowed_nets = [
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("127.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
            ipaddress.ip_network("198.18.0.0/15"),    # RFC 2544 / Fake-IP test
            ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
            ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
        ]
        local_path_re = re.compile(r"(?:[A-Za-z]:\\Users\\|/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/)")
        for rel, path in self._walk_repo_files():
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read()
            for ip_s in set(ipv4_re.findall(txt)):
                if ip_s in allowed_exact:
                    continue
                addr = ipaddress.ip_address(ip_s)
                if any(addr in net for net in allowed_nets):
                    continue
                self.fail("仓库文件 %s 含非白名单公网 IP: %s（请改用 RFC5737 文档段或 8.8.8.8）" % (rel, ip_s))
            m = local_path_re.search(txt)
            self.assertIsNone(m, "仓库文件 %s 含本机绝对路径: %s" % (rel, m.group(0) if m else ""))

    def test_demo_uses_public_dns_and_no_fakeip(self):
        with open(os.path.join(ROOT, "examples", "demo.txt"), encoding="utf-8") as f:
            demo = f.read()
        self.assertIn("8.8.8.8", demo)
        self.assertNotIn("198.18.", demo)


class TestProxyAndSecretRedaction(unittest.TestCase):
    def test_sanitize_proxy(self):
        self.assertEqual(PRIV.sanitize_proxy("http://alice:s3cr3t@10.0.0.2:7890"), "http://***@10.0.0.2:7890")
        self.assertEqual(PRIV.sanitize_proxy("https://tok@proxy.example:443"), "https://***@proxy.example:443")
        self.assertEqual(PRIV.sanitize_proxy("http://127.0.0.1:7890"), "http://127.0.0.1:7890")
        self.assertEqual(PRIV.sanitize_proxy("direct"), "direct")

    def test_socks_proxy_validation_and_real_socks5h_tunnel(self):
        # socks5 / socks5h 现已原生零依赖支持；socks4 仍给出清晰报错且不漏密码
        self.assertEqual(PRIV.check_proxy_scheme("socks5h://u:p@127.0.0.1:1080"), "socks5h://u:p@127.0.0.1:1080")
        with self.assertRaises(ValueError) as cm:
            PRIV.check_proxy_scheme("socks4://user:TOPSECRET@127.0.0.1:1080")
        self.assertNotIn("TOPSECRET", str(cm.exception))

        # 离线环回模拟 SOCKS5h 代理（RFC 1928 + RFC 1929 鉴权 + 远端域名 ATYP=0x03），零联网验证隧道
        import socket
        import struct
        import ipcheck_lib.socks as SOCKS

        captured = {}
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]

        def handle_one(expect_user, expect_pass, reject_auth=False):
            conn, _ = srv.accept()
            try:
                ver, nmethods = conn.recv(2)
                methods = conn.recv(nmethods)
                assert ver == 5 and 2 in methods
                conn.sendall(b"\x05\x02")  # 选择用户名密码认证
                aver = conn.recv(1)[0]
                ulen = conn.recv(1)[0]
                user = conn.recv(ulen).decode("utf-8")
                plen = conn.recv(1)[0]
                pwd = conn.recv(plen).decode("utf-8")
                assert aver == 1
                if reject_auth or user != expect_user or pwd != expect_pass:
                    conn.sendall(b"\x01\x01")
                    return
                conn.sendall(b"\x01\x00")
                hdr = conn.recv(4)
                captured["atyp"] = hdr[3]
                if hdr[3] == 3:
                    hlen = conn.recv(1)[0]
                    captured["host"] = conn.recv(hlen).decode("ascii")
                captured["port"] = struct.unpack("!H", conn.recv(2))[0]
                conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                req = conn.recv(1024)
                captured["req"] = req
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            finally:
                conn.close()

        try:
            t1 = threading.Thread(target=handle_one, args=("alice", "PASS_999"), daemon=True)
            t1.start()
            opener = SOCKS.build_proxy_opener("socks5h://alice:PASS_999@127.0.0.1:%d" % port)
            with opener.open("http://example.invalid/ping", timeout=5) as resp:
                self.assertEqual(resp.read(), b"OK")
            t1.join(timeout=3)
            self.assertEqual(captured.get("atyp"), 3)  # socks5h 发送域名，避免本机 DNS 泄漏
            self.assertEqual(captured.get("host"), "example.invalid")
            self.assertEqual(captured.get("port"), 80)

            # 密码错误时报错消息必须已脱敏
            t2 = threading.Thread(target=handle_one, args=("alice", "PASS_999", True), daemon=True)
            t2.start()
            with self.assertRaises(OSError) as cm2:
                SOCKS.socks5_connect("socks5h://alice:WRONG_SECRET_77@127.0.0.1:%d" % port, "example.invalid", 80, timeout=5)
            t2.join(timeout=3)
            self.assertNotIn("WRONG_SECRET_77", str(cm2.exception))
        finally:
            srv.close()

    def test_webui_origin_and_dns_rebinding_guard(self):
        import ipcheck_lib.webui as WEB
        self.assertTrue(WEB._is_allowed_local_origin("127.0.0.1:8788", "http://127.0.0.1:8788", "127.0.0.1", 8788))
        self.assertFalse(WEB._is_allowed_local_origin("evil.attacker.com:8788", "", "127.0.0.1", 8788))
        self.assertFalse(WEB._is_allowed_local_origin("127.0.0.1:8788", "https://evil.com", "127.0.0.1", 8788))

    def test_node_save_and_compare_strip_proxy_credentials(self):
        secret_proxy = "http://myuser:MY_SUPER_PASS_99@proxy.example:8080"
        row = {"site": "google", "verdict": "连接成功(未验证登录/功能)", "detail": "120ms · HTTP 204",
               "status": 204, "url": "https://www.google.com/generate_204", "note": "",
               "elapsed_ms": 120, "layers": None}
        with tempfile.TemporaryDirectory() as d:
            hpath = os.path.join(d, "hist.jsonl")
            with mock.patch.dict(os.environ, {"IPCHECK_HISTORY": hpath}), \
                    mock.patch.object(PROBE, "egress_via", lambda proxy, timeout: "203.0.113.5"), \
                    mock.patch.object(PROBE, "run_probe", lambda **k: [row]):
                # 1) node --save
                buf = io.StringIO()
                with mock.patch.object(sys, "stdout", buf):
                    rc = CLI.main(["node", "--proxy", secret_proxy, "--samples", "1", "--save", "--json"])
                self.assertEqual(rc, 0)
                self.assertNotIn("MY_SUPER_PASS_99", buf.getvalue())
                self.assertNotIn("myuser", buf.getvalue())
                with open(hpath, encoding="utf-8") as f:
                    saved = f.read()
                self.assertNotIn("MY_SUPER_PASS_99", saved)
                self.assertNotIn("myuser", saved)
                self.assertIn("http://***@proxy.example:8080", saved)

                # 2) compare
                buf2 = io.StringIO()
                with mock.patch.object(sys, "stdout", buf2):
                    rc2 = CLI.main(["compare", "--nodes", secret_proxy, "--samples", "1", "--json"])
                self.assertEqual(rc2, 0)
                self.assertNotIn("MY_SUPER_PASS_99", buf2.getvalue())
                parsed = json.loads(buf2.getvalue())
                self.assertEqual(parsed["best"], "http://***@proxy.example:8080")
                self.assertEqual(parsed["nodes"][0]["avg_latency_ms"], 120)

    def test_ipinfo_uses_bearer_header_not_query_param(self):
        seen = {}

        def fake_get(url, headers=None, timeout=None, retries=1):
            seen["url"] = url
            seen["headers"] = headers or {}
            return 200, json.dumps({"country": "US", "city": "LA", "org": "AS15169 Google LLC"})

        with mock.patch.dict(os.environ, {"IPINFO_TOKEN": "TOK_SECRET_ABC123"}), \
                mock.patch.object(S, "http_get", fake_get):
            S.src_ipinfo("8.8.8.8", 5)
        self.assertNotIn("TOK_SECRET_ABC123", seen["url"])
        self.assertNotIn("token=", seen["url"])
        self.assertEqual(seen["headers"].get("Authorization"), "Bearer TOK_SECRET_ABC123")

    def test_scamalytics_and_cache_redact_key_on_error(self):
        def boom(url, headers=None, timeout=None, retries=1):
            raise RuntimeError("HTTP 403 for " + url)

        with tempfile.TemporaryDirectory() as d:
            cpath = os.path.join(d, "cache.json")
            with mock.patch.dict(os.environ, {
                "SCAMALYTICS_USER": "acct_u1",
                "SCAMALYTICS_KEY": "SCAM_KEY_XYZ987",
                "IPCHECK_CACHE": cpath,
            }), mock.patch.object(S, "http_get", boom):
                CACHE._CACHE = None
                res = CACHE.fetch("scamalytics", "8.8.8.8", S.src_scamalytics, 5, no_cache=True)
            self.assertFalse(res["ok"])
            self.assertNotIn("SCAM_KEY_XYZ987", res["error"])
            self.assertNotIn("acct_u1", res["error"])

    def test_doctor_never_prints_secret_values(self):
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {
            "ABUSEIPDB_API_KEY": "ABUSE_SECRET_777",
            "IPCHECK_PROXY": "http://u:PROXY_SECRET_888@127.0.0.1:7890",
        }), mock.patch.object(sys, "stdout", buf):
            rc = CLI.main(["doctor"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertNotIn("ABUSE_SECRET_777", out)
        self.assertNotIn("PROXY_SECRET_888", out)
        self.assertIn("ABUSEIPDB_API_KEY", out)
        self.assertIn("http://***@127.0.0.1:7890", out)


class TestPrivacyModes(unittest.TestCase):
    def test_redact_masks_ip_dns_and_hostname(self):
        agg = ic.aggregate("203.0.113.42", [{
            "source": "ipinfo", "ok": True,
            "data": {"country": "US", "country_code": "US", "hostname": "secret.myhome.isp",
                     "asn_org": "AS64512 Home ISP"},
            "error": None,
        }])
        agg["env"] = {"local_utc": 8, "ip_utc": -5, "tz_ok": False,
                      "dns": {"ip": "198.51.100.77", "geo": "CN"}, "warn": True, "notes": []}
        red = PRIV.redact_agg(agg)
        self.assertEqual(red["ip"], "203.0.*.*")
        self.assertEqual(red["network"]["hostname"], "[redacted]")
        self.assertEqual(red["env"]["dns"]["ip"], "198.51.*.*")
        self.assertNotIn("203.0.113.42", json.dumps(red))
        self.assertNotIn("198.51.100.77", json.dumps(red))

    def test_no_cache_does_not_write_disk(self):
        with tempfile.TemporaryDirectory() as d:
            cpath = os.path.join(d, "should_not_exist.json")
            with mock.patch.dict(os.environ, {"IPCHECK_CACHE": cpath}):
                CACHE._CACHE = None
                r = CACHE.fetch("ipinfo", "8.8.8.8", lambda ip, t: {"country": "US"}, 5,
                                validator=lambda x: True, no_cache=True)
                self.assertTrue(r["ok"])
                self.assertEqual(r["cache_status"], "bypassed")
                self.assertFalse(os.path.exists(cpath))

    def test_strict_tls_blocks_plaintext_http_and_udp_dns(self):
        HTTP.set_http_options(strict_tls=True)
        try:
            with self.assertRaises(RuntimeError) as cm:
                HTTP.http_get("http://ip-api.com/json/8.8.8.8", timeout=5, retries=0)
            self.assertIn("严格 TLS", str(cm.exception))

            called_udp = {"n": 0}

            def bad_udp(*a, **k):
                called_udp["n"] += 1
                return "127.0.0.2"

            with mock.patch.object(S, "_dns_query_a", bad_udp), \
                    mock.patch.object(S, "_doh_query_a", lambda *a, **k: ("a", "127.0.0.2")):
                d = S.src_spamhaus("203.0.113.10", 5)
            self.assertEqual(called_udp["n"], 0)
            self.assertTrue(d["malicious"])
            self.assertIn("严格TLS", d["via"])
        finally:
            HTTP.set_http_options(strict_tls=False)


class TestGatewayHardening(unittest.TestCase):
    def test_gateway_rejects_query_token_by_default_and_redacts_logs(self):
        h = object.__new__(gw.Handler)
        h.gateway_token = "GW_TOK_SECRET_555"
        h.allow_query_token = False
        h.headers = {}
        self.assertFalse(h._authorized({"token": ["GW_TOK_SECRET_555"]}))

        h.headers = {"Authorization": "Bearer GW_TOK_SECRET_555"}
        self.assertTrue(h._authorized({}))

        h.address_string = lambda: "127.0.0.1"
        err_buf = io.StringIO()
        with mock.patch.object(sys, "stderr", err_buf):
            h.log_message('"%s" %s', "GET /check?ip=8.8.8.8&token=GW_TOK_SECRET_555 HTTP/1.1", 401)
        self.assertNotIn("GW_TOK_SECRET_555", err_buf.getvalue())
        self.assertIn("token=***", err_buf.getvalue())

    def test_gateway_normalizes_ipv6_and_singleflight(self):
        gw._cache.clear()
        gw._inflight.clear()
        calls = {"n": 0}

        def slow_check(ip):
            calls["n"] += 1
            time.sleep(0.15)
            return {"ip": ip, "verdict": {"risk_level": "clean"}}

        k1 = gw._normalize_ip("2001:0db8:0:0::1")
        k2 = gw._normalize_ip("2001:db8::1")
        self.assertEqual(k1, k2)

        results = []
        with mock.patch.object(gw.ipcheck, "check_ip", slow_check):
            ts = [threading.Thread(target=lambda: results.append(gw._fetch_singleflight(k1, 60)))
                  for _ in range(5)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(len(results), 5)
        self.assertEqual(calls["n"], 1)  # 5 个并发请求只触发 1 次上游查询


if __name__ == "__main__":
    unittest.main(verbosity=2)
