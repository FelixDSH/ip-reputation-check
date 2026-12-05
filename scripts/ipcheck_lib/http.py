# -*- coding: utf-8 -*-
"""http.py — 标准库 HTTP/HTTPS 封装（TLS 安全默认 + 可选代理 + 异常凭证脱敏）。"""
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from ipcheck_lib.constants import DEFAULT_TIMEOUT, UA
from ipcheck_lib.privacy import check_proxy_scheme, redact_secrets
from ipcheck_lib.socks import build_proxy_opener

_STRICT_TLS = False
_DEFAULT_PROXY = None


def set_http_options(strict_tls=None, proxy=None):
    """设置全局 HTTP 运行时策略（strict_tls 禁用明文 http://，proxy 指定查询代理）。"""
    global _STRICT_TLS, _DEFAULT_PROXY
    if strict_tls is not None:
        _STRICT_TLS = bool(strict_tls)
    if proxy is not None:
        _DEFAULT_PROXY = check_proxy_scheme(proxy) if proxy else None


def is_strict_tls():
    return _STRICT_TLS or (os.environ.get("IPCHECK_STRICT_TLS", "").strip().lower() in ("1", "true", "yes"))


def _make_opener(proxy=None):
    # 使用标准安全上下文（不降低 TLS 级别），原生支持 HTTP/HTTPS/SOCKS5/SOCKS5h。
    ctx = ssl.create_default_context()
    if proxy:
        check_proxy_scheme(proxy)
    return build_proxy_opener(proxy=proxy, context=ctx)


_OPENER = _make_opener()


def _check_scheme(url):
    if is_strict_tls() and str(url).lower().startswith("http://"):
        raise RuntimeError("严格 TLS 模式已禁用明文 HTTP 源（%s）" % urllib.parse.urlparse(url).hostname)


def _sanitized_error(exc):
    msg = redact_secrets(str(exc))
    if isinstance(exc, urllib.error.HTTPError):
        return RuntimeError("HTTP %d: %s" % (exc.code, msg))
    return RuntimeError(msg)


def _get_opener(proxy=None):
    px = proxy or _DEFAULT_PROXY
    if px:
        return _make_opener(px)
    return _OPENER


def http_get(url, headers=None, timeout=DEFAULT_TIMEOUT, retries=1, proxy=None):
    """返回 (status, text)。失败抛已脱敏异常。"""
    _check_scheme(url)
    h = {"User-Agent": UA, "Accept": "application/json, text/html, */*"}
    if headers:
        h.update(headers)
    opener = _get_opener(proxy)
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=h)
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read()
                enc = resp.headers.get_content_charset() or "utf-8"
                return resp.status, raw.decode(enc, "replace")
        except Exception as e:  # noqa: BLE001
            last = e
            if attempt < retries:
                time.sleep(0.6 * (attempt + 1))
    raise _sanitized_error(last)


def _j(text):
    return json.loads(text)


def http_post_json(url, body_obj, headers=None, timeout=DEFAULT_TIMEOUT, retries=1, proxy=None):
    """POST JSON，返回 (status, text)。"""
    _check_scheme(url)
    h = {"User-Agent": UA, "Accept": "application/json",
         "Content-Type": "application/json"}
    if headers:
        h.update(headers)
    payload = json.dumps(body_obj).encode("utf-8")
    opener = _get_opener(proxy)
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=payload, headers=h, method="POST")
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read()
                enc = resp.headers.get_content_charset() or "utf-8"
                return resp.status, raw.decode(enc, "replace")
        except urllib.error.HTTPError as e:
            try:
                return e.code, e.read().decode("utf-8", "replace")
            except Exception:
                last = e
        except Exception as e:  # noqa: BLE001
            last = e
            if attempt < retries:
                time.sleep(0.6 * (attempt + 1))
    raise _sanitized_error(last)


def _to_int(v):
    try:
        return int(float(v))
    except Exception:
        return None


def _pick(*vals):
    for v in vals:
        if v is not None and v != "" and v is not False:
            return v
    return None


__all__ = [
    "_make_opener", "_OPENER", "http_get", "_j", "http_post_json",
    "_to_int", "_pick", "set_http_options", "is_strict_tls",
]
