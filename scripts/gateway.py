#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gateway.py — 多人/团队共用的 IP 检测网关（把 key 藏在服务端，客户端无需任何 key）
================================================================================

安全与工程特性：
  - 服务端持有源 API Key（环境变量），客户端零 key
  - 内存 LRU + TTL 缓存（按规范化 IP 建键，防止 IPv6 变体绕过缓存）
  - Singleflight 并发合并：同 IP 并发请求只触发一次上游查询，保护配额
  - 按客户端 IP 滑动窗口限流（自动清理过期客户端键，防内存泄漏）
  - 认证默认仅接受 Authorization: Bearer 头（禁用 URL query ?token=，防止日志泄露）；日志自动脱敏
  - 不向客户端暴露原始上游异常栈/敏感信息；附带基础安全响应头

用法（推荐用环境变量传令牌，避免 --token 出现在进程列表中）：
  export IPHUB_API_KEY=xxx
  export ABUSEIPDB_API_KEY=xxx
  export GATEWAY_TOKEN=SECRET
  python scripts/gateway.py --host 127.0.0.1 --port 8787 --ttl 300 --rate 60

客户端：
  set IPCHECK_GATEWAY=https://your-gateway.example.com
  set IPCHECK_GATEWAY_TOKEN=SECRET
  python scripts/ipcheck.py 8.8.8.8

接口：
  GET /check?ip=8.8.8.8        -> 聚合 JSON（与 ipcheck --json 同结构）
  GET /health                  -> {"ok":true,"version":"2.0.0"}
"""
import argparse
import hmac
import ipaddress
import json
import os
import sys
import threading
import time
from collections import OrderedDict, defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipcheck  # noqa: E402
from ipcheck_lib.constants import VERSION  # noqa: E402
from ipcheck_lib.http import set_http_options  # noqa: E402
from ipcheck_lib.privacy import redact_secrets  # noqa: E402

_lock = threading.Lock()
_cache = OrderedDict()        # normalized_ip -> (expire_ts, agg_dict)
CACHE_MAX = 5000
_rate = defaultdict(deque)    # client_ip -> deque[timestamps]
_rate_ops = 0
RATE_WINDOW = 60.0
_inflight = {}                # normalized_ip -> {"event": Event, "result": None, "error": None}


def _normalize_ip(ip):
    return ipaddress.ip_address(ip).compressed


def _get_cached(cache_key):
    with _lock:
        item = _cache.get(cache_key)
        if item and item[0] > time.time():
            _cache.move_to_end(cache_key)
            return item[1]
        if item:
            _cache.pop(cache_key, None)
    return None


def _set_cached(cache_key, agg, ttl):
    with _lock:
        _cache[cache_key] = (time.time() + ttl, agg)
        _cache.move_to_end(cache_key)
        now = time.time()
        for k in [k for k, v in list(_cache.items()) if v[0] <= now]:
            _cache.pop(k, None)
        while len(_cache) > CACHE_MAX:
            _cache.popitem(last=False)


def _rate_ok(client_ip, limit):
    global _rate_ops
    if limit <= 0:
        return True
    now = time.time()
    with _lock:
        dq = _rate[client_ip]
        while dq and now - dq[0] > RATE_WINDOW:
            dq.popleft()
        _rate_ops += 1
        if _rate_ops >= 200:
            _rate_ops = 0
            stale = [k for k, q in list(_rate.items()) if (not q) or (now - q[-1] > RATE_WINDOW)]
            for k in stale:
                _rate.pop(k, None)
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True


def _fetch_singleflight(cache_key, ttl):
    """合并同一 IP 的并发上游查询，避免瞬间击穿配额。返回 (agg, cached_bool)。"""
    agg = _get_cached(cache_key)
    if agg is not None:
        return agg, True

    leader = False
    with _lock:
        agg = _cache.get(cache_key)
        if agg and agg[0] > time.time():
            _cache.move_to_end(cache_key)
            return agg[1], True
        slot = _inflight.get(cache_key)
        if slot is None:
            slot = {"event": threading.Event(), "result": None, "error": None}
            _inflight[cache_key] = slot
            leader = True

    if not leader:
        slot["event"].wait(timeout=60)
        if slot["error"] is not None:
            raise slot["error"]
        if slot["result"] is not None:
            return slot["result"], True
        raise RuntimeError("inflight query timed out")

    try:
        res = ipcheck.check_ip(cache_key)
        _set_cached(cache_key, res, ttl)
        slot["result"] = res
        return res, False
    except Exception as e:  # noqa: BLE001
        slot["error"] = e
        raise
    finally:
        with _lock:
            _inflight.pop(cache_key, None)
            slot["event"].set()


class Handler(BaseHTTPRequestHandler):
    server_version = "ipcheck-gateway/" + VERSION
    gateway_token = None
    allow_query_token = False
    ttl = 300
    rate = 60
    trust_xff = False

    def _token_eq(self, a, b):
        if a is None or b is None:
            return False
        try:
            return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))
        except Exception:
            return False

    def _send(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def _client_key(self):
        if self.trust_xff:
            xff = self.headers.get("X-Forwarded-For", "")
            parts = [x.strip() for x in xff.split(",") if x.strip()]
            if parts:
                # 取反向代理追加的最右一跳，防止客户端伪造 X-Forwarded-For 首位绕过限流
                return parts[-1]
        return self.client_address[0]

    def _authorized(self, qs):
        if not self.gateway_token:
            return True
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer ") and self._token_eq(auth[7:].strip(), self.gateway_token):
            return True
        if self.allow_query_token:
            qtok = qs.get("token", [None])[0]
            if qtok and self._token_eq(qtok, self.gateway_token):
                return True
        return False

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if u.path == "/health":
            return self._send(200, {"ok": True, "version": VERSION})
        if u.path != "/check":
            return self._send(404, {"error": "not found"})
        if not self._authorized(qs):
            return self._send(401, {"error": "unauthorized"})

        raw_ip = (qs.get("ip", [""])[0] or "").strip()
        try:
            cache_key = _normalize_ip(raw_ip)
        except ValueError:
            return self._send(400, {"error": "invalid ip"})

        client_ip = self._client_key()
        if not _rate_ok(client_ip, self.rate):
            return self._send(429, {"error": "rate limit exceeded, retry later"})

        try:
            agg, cached = _fetch_singleflight(cache_key, self.ttl)
        except Exception as e:  # noqa: BLE001
            sys.stderr.write("[gw error] check %s failed: %s\n" % (cache_key, redact_secrets(str(e))))
            return self._send(502, {"error": "upstream query failed"})

        payload = dict(agg)
        payload["_gateway"] = {"cached": cached, "ttl": self.ttl}
        return self._send(200, payload)

    def log_message(self, fmt, *args):
        msg = redact_secrets(fmt % args, extra_secrets=(self.gateway_token,) if self.gateway_token else None)
        sys.stderr.write("[gw %s] %s\n" % (self.address_string(), msg))


def main():
    ap = argparse.ArgumentParser(description="IP 检测共享网关（服务端持 key，客户端免 key）")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--ttl", type=int, default=300, help="缓存秒数")
    ap.add_argument("--rate", type=int, default=60, help="每客户端 IP 每分钟次数，0=不限")
    ap.add_argument("--token", default=os.environ.get("GATEWAY_TOKEN", "").strip(),
                    help="访问令牌（强烈推荐用环境变量 GATEWAY_TOKEN，避免泄露到进程列表）")
    ap.add_argument("--allow-query-token", action="store_true",
                    help="兼容模式：允许 ?token= URL 参数（不推荐，易进入反代日志）")
    ap.add_argument("--only", default=None, help="固定使用这些源，逗号分隔")
    ap.add_argument("--strict-tls", action="store_true", help="严格 TLS：禁用明文 HTTP 源与本机明文 UDP DNS")
    ap.add_argument("--trust-proxy", action="store_true",
                    help="信任单层反向代理追加的 X-Forwarded-For 最右地址作为限流键")
    args = ap.parse_args()

    if args.only:
        ipcheck.set_only_sources([x.strip() for x in args.only.split(",") if x.strip()])
    if args.strict_tls:
        set_http_options(strict_tls=True)

    Handler.gateway_token = args.token or None
    Handler.allow_query_token = bool(args.allow_query_token)
    Handler.ttl = args.ttl
    Handler.rate = args.rate
    Handler.trust_xff = args.trust_proxy

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    keys = [k for k in ("IPHUB_API_KEY", "ABUSEIPDB_API_KEY", "IPINFO_TOKEN", "VIRUSTOTAL_API_KEY") if os.environ.get(k)]
    print("ipcheck-gateway v%s 监听 http://%s:%d" % (VERSION, args.host, args.port))
    print("  TTL=%ss  rate=%s/min  token=%s  strict_tls=%s  服务端已配 key: %s"
          % (args.ttl, args.rate, "有(Bearer)" if args.token else "无",
             "开" if args.strict_tls else "关", ", ".join(keys) or "无（仍可免 key 跑基础源）"))
    if args.host not in ("127.0.0.1", "::1", "localhost") and not args.token:
        print("  ⚠️ 警告：监听非本机地址且未配置 GATEWAY_TOKEN，建议设置令牌并置于 HTTPS 反向代理之后！",
              file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n停止")
        srv.shutdown()


if __name__ == "__main__":
    main()
