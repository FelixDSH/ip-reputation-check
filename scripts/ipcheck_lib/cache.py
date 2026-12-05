# -*- coding: utf-8 -*-
"""cache.py — 来源级结果缓存（只缓存各来源原始结果，不缓存最终判断）。

要点：
- 键 = 解析器版本 + 来源 + 规范化 IP；存各来源有效结果；聚合始终用当前版本重算。
- 时间字段：fetched_at / data_time / expires_at / served_at / cache_status。
- 读缓存不改写 fetched_at；名单源以"名单实际取得时间"作为 fetched_at。
- 过期分级：在允许回退期内 -> 可用但标 expired_refresh_failed；超过 max_stale -> 仅历史、不参与判断(ok=False)。
- 条目校验：非 dict / data 非 dict / 时间字段类型错 -> 忽略重查。
- 支持 refresh=True 强制绕过，no_cache=True 无痕模式（不读不写磁盘缓存）。
- 文件权限：POSIX 下强制 0600，防止多用户系统读取本地查询历史；错误信息写前脱敏。
"""
import inspect
import ipaddress
import json
import os
import threading
import time

from ipcheck_lib.constants import VERSION
from ipcheck_lib.privacy import redact_secrets, write_private_file

_LOCK = threading.Lock()
_CACHE = None
PARSER_VERSION = VERSION
MAX_ENTRIES = 5000

_TTL_GEO = 6 * 3600
_TTL_REGISTRY = 24 * 3600
_TTL_BGP = 300
_TTL_TOR = 3600
_TTL_REPUT = 30 * 60

_DAY = 86400
_MAX_STALE = {
    "ipinfo": 30 * _DAY, "ipapi": 30 * _DAY, "ipwhois": 30 * _DAY, "ipquery": 30 * _DAY,
    "dbip": 30 * _DAY, "maxmind": 30 * _DAY, "rdap": 90 * _DAY, "ripe_bgp": 1 * _DAY,
    "tor_exit": 7 * _DAY,
}
_MAX_STALE_DEFAULT = 7 * _DAY


def cache_path():
    return os.environ.get("IPCHECK_CACHE", "").strip() or os.path.join(
        os.path.expanduser("~"), ".ipcheck_cache.json")


def _ts(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(t if t is not None else time.time()))


def default_ttl(source):
    if source in ("ipinfo", "ipapi", "ipwhois", "ipquery", "dbip", "maxmind"):
        return _TTL_GEO
    if source in ("rdap",):
        return _TTL_REGISTRY
    if source in ("ripe_bgp",):
        return _TTL_BGP
    if source in ("tor_exit",):
        return _TTL_TOR
    return _TTL_REPUT


def max_stale(source):
    return _MAX_STALE.get(source, _MAX_STALE_DEFAULT)


def normalize_ip(ip):
    try:
        return ipaddress.ip_address(ip).compressed
    except ValueError:
        return ip


def make_key(source, ip, version=PARSER_VERSION):
    return "%s|%s|%s" % (version, source, normalize_ip(ip))


def _load():
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    try:
        with open(cache_path(), encoding="utf-8") as f:
            obj = json.load(f)
            _CACHE = obj if isinstance(obj, dict) else {}
    except Exception:
        _CACHE = {}
    return _CACHE


def _evict_if_needed(c):
    if len(c) <= MAX_ENTRIES:
        return
    now = time.time()
    # 先删过期项，仍超上限则按 expires_ts 淘汰最旧
    for k in [k for k, v in list(c.items()) if not _valid_entry(v) or v.get("expires_ts", 0) <= now]:
        c.pop(k, None)
    if len(c) > MAX_ENTRIES:
        order = sorted(c.items(), key=lambda kv: kv[1].get("expires_ts", 0) if isinstance(kv[1], dict) else 0)
        for k, _ in order[:len(c) - MAX_ENTRIES]:
            c.pop(k, None)


def _save():
    if _CACHE is None:
        return
    try:
        _evict_if_needed(_CACHE)
        write_private_file(cache_path(), json.dumps(_CACHE, ensure_ascii=False))
    except Exception:
        pass


def reset():
    global _CACHE
    with _LOCK:
        _CACHE = {}


def _valid_entry(ent):
    """条目结构校验：类型不对就丢弃（不崩溃）。"""
    if not isinstance(ent, dict):
        return False
    if not isinstance(ent.get("data"), dict):
        return False
    if not isinstance(ent.get("expires_ts"), (int, float)):
        return False
    if not isinstance(ent.get("fetched_at"), str):
        return False
    return True


def get_entry(source, ip):
    with _LOCK:
        ent = _load().get(make_key(source, ip))
        return dict(ent) if _valid_entry(ent) else {}


def put_entry(source, ip, data, data_time, ttl, fetched_at=None):
    with _LOCK:
        c = _load()
        now = time.time()
        c[make_key(source, ip)] = {
            "data": data, "fetched_at": fetched_at or _ts(now),
            "data_time": data_time, "expires_ts": now + ttl, "expires_at": _ts(now + ttl)}
        _save()


def cache_stats():
    """返回缓存文件统计信息（用于 ipcheck cache / doctor）。"""
    p = cache_path()
    now = time.time()
    with _LOCK:
        c = _load()
        total = len(c)
        valid = 0
        expired = 0
        invalid = 0
        for v in c.values():
            if not _valid_entry(v):
                invalid += 1
            elif now < v["expires_ts"]:
                valid += 1
            else:
                expired += 1
    exists = os.path.exists(p)
    size = os.path.getsize(p) if exists else 0
    mode = None
    if exists and os.name != "nt":
        try:
            mode = oct(os.stat(p).st_mode & 0o777)
        except OSError:
            mode = None
    return {
        "path": p, "exists": exists, "size_bytes": size, "mode": mode,
        "total": total, "valid": valid, "expired": expired, "invalid": invalid,
    }


def prune_expired():
    """清理已过期和结构损坏的缓存条目，返回移除数量。"""
    now = time.time()
    with _LOCK:
        c = _load()
        bad = [k for k, v in list(c.items()) if (not _valid_entry(v)) or v["expires_ts"] <= now]
        for k in bad:
            c.pop(k, None)
        if bad:
            _save()
        return len(bad)


def clear_cache():
    """清空全部本地来源缓存并删除缓存文件，返回原条目数。"""
    global _CACHE
    p = cache_path()
    with _LOCK:
        n = len(_load())
        _CACHE = {}
        try:
            if os.path.exists(p):
                os.remove(p)
        except OSError:
            pass
    return n


def _call_source(fn, ip, timeout, refresh):
    try:
        params = inspect.signature(fn).parameters
        accepts = "refresh" in params or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        accepts = False
    return fn(ip, timeout, refresh=refresh) if accepts else fn(ip, timeout)


def _result(source, ok, data, error, status, query_time, data_time, expires_at, cache_status, **extra):
    r = {"source": source, "ok": ok, "data": data,
         "error": redact_secrets(error) if error else error,
         "status": status,
         "query_time": query_time, "data_time": data_time, "expires_at": expires_at,
         "served_at": _ts(), "cache_status": cache_status}
    r.update(extra)
    return r


def fetch(source, ip, fn, timeout, refresh=False, validator=None, no_cache=False):
    """带缓存的单源查询；永不抛异常，返回统一结果 dict。no_cache=True 时不读不写磁盘。"""
    now = time.time()
    ent = {}
    if not no_cache:
        with _LOCK:
            raw = _load().get(make_key(source, ip))
            ent = dict(raw) if _valid_entry(raw) else {}

        if ent and not refresh and now < ent["expires_ts"]:
            data = ent["data"]
            ok = bool(data) and (validator(data) if validator else True)
            return _result(source, ok, data, None, "ok" if ok else "empty",
                           ent["fetched_at"], ent.get("data_time"), ent.get("expires_at"), "valid")

    try:
        d = _call_source(fn, ip, timeout, refresh or no_cache)
        if not d or (validator and not validator(d)):
            raise RuntimeError("空响应/无有效字段")
        data_time = d.get("list_fetched_at") if isinstance(d, dict) else None
        fetched_at = data_time or _ts(now)
        ttl = default_ttl(source)
        if not no_cache:
            put_entry(source, ip, d, data_time, ttl, fetched_at=fetched_at)
        return _result(source, True, d, None, "ok", fetched_at, data_time,
                       None if no_cache else _ts(now + ttl),
                       "bypassed" if no_cache else ("refreshed" if ent else "fresh"))
    except Exception as e:  # noqa: BLE001
        err_msg = redact_secrets(str(e))
        if ent and not no_cache:
            data = ent["data"]
            ok = bool(data) and (validator(data) if validator else True)
            stale = now - ent["expires_ts"]
            if stale > max_stale(source):
                return _result(source, False, data,
                               "过期过久(仅历史，不参与判断)：%s" % err_msg, "stale",
                               ent["fetched_at"], ent.get("data_time"), ent.get("expires_at"),
                               "expired_too_old", stale_seconds=int(stale))
            return _result(source, ok, data, "刷新失败，展示过期缓存：%s" % err_msg,
                           "ok" if ok else "error", ent["fetched_at"], ent.get("data_time"),
                           ent.get("expires_at"), "expired_refresh_failed", stale_seconds=int(stale))
        return _result(source, False, {}, err_msg, "error", _ts(now), None, None,
                       "bypassed" if no_cache else "none")


__all__ = [
    "fetch", "get_entry", "put_entry", "make_key", "normalize_ip", "default_ttl",
    "max_stale", "reset", "cache_path", "cache_stats", "prune_expired", "clear_cache",
    "PARSER_VERSION",
]
