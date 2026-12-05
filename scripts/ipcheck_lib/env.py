# -*- coding: utf-8 -*-
"""env.py — 当前出口 IP、HTTPS 优先地理回显与环境一致性（时区/DNS）。"""
import datetime
import re
import urllib.parse

from ipcheck_lib.constants import DEFAULT_TIMEOUT
from ipcheck_lib.http import _j, http_get, is_strict_tls
from ipcheck_lib.privacy import redact_secrets


def _local_utc_offset():
    return datetime.datetime.now().astimezone().utcoffset().total_seconds() / 3600.0


def get_dns_resolver(timeout=DEFAULT_TIMEOUT, proxy=None):
    """通过 edns.ip-api.com 拿当前 DNS 解析器出口（用于 DNS 泄漏判断）。"""
    try:
        _, txt = http_get("https://edns.ip-api.com/json", timeout=timeout, retries=0, proxy=proxy)
        d = _j(txt).get("dns", {}) or {}
        return {"ip": d.get("ip"), "geo": d.get("geo")}
    except Exception as e:  # noqa: BLE001
        return {"ip": None, "geo": None, "error": redact_secrets(str(e))}


def env_consistency(geo, do_dns=True, proxy=None):
    """环境一致性：本机时区 vs IP 时区、DNS 出口国家 vs IP 国家（防关联指纹）。"""
    notes = []
    warn = False
    offset_local = _local_utc_offset()
    lon = geo.get("lon")
    ip_off = None
    tz_ok = None
    if lon is not None:
        try:
            ip_off = round(float(lon) / 15.0)
        except (TypeError, ValueError):
            ip_off = None
    if ip_off is not None:
        diff = abs(offset_local - ip_off)
        tz_ok = diff < 2
        if not tz_ok:
            warn = True
            notes.append("时区不一致：本机 UTC%+g vs IP≈UTC%+g（差 %g 小时）→ 浏览器时区指纹会穿帮"
                         % (offset_local, ip_off, diff))
    dns = {}
    if do_dns:
        dns = get_dns_resolver(proxy=proxy)
        dgeo = dns.get("geo") or ""
        ipc = geo.get("country") or ""
        dns_country = dgeo.split(" - ")[0].strip() if dgeo else None
        if dns_country and ipc:
            dns_ok = (ipc.lower() in dgeo.lower()) or (dns_country.lower() in ipc.lower())
            if not dns_ok:
                warn = True
                notes.append("DNS 出口与 IP 国家不一致：DNS=%s，IP=%s → 可能 DNS 泄漏/未走代理"
                             % (dns_country, ipc))
    return {"local_utc": offset_local, "ip_utc": ip_off, "tz_ok": tz_ok,
            "dns": dns, "warn": warn, "notes": notes}


def get_egress_geo(ip, timeout=DEFAULT_TIMEOUT, proxy=None):
    """HTTPS 优先获取出口 IP 简要地理信息（不再默认走明文 http://ip-api.com）。"""
    q = urllib.parse.quote(ip, safe=":")
    # 1) ipwho.is (HTTPS, 免 key, 含 country/city/timezone/lat/lon/isp)
    try:
        _, txt = http_get("https://ipwho.is/%s" % q, timeout=timeout, retries=0, proxy=proxy)
        d = _j(txt)
        if d.get("success", True) and d.get("country"):
            return {
                "country": d.get("country"), "country_code": d.get("country_code"),
                "city": d.get("city"), "timezone": (d.get("timezone") or {}).get("id"),
                "lat": d.get("latitude"), "lon": d.get("longitude"),
                "isp": (d.get("connection") or {}).get("isp"),
            }
    except Exception:
        pass
    # 2) ipquery.io (HTTPS, 免 key)
    try:
        _, txt = http_get("https://api.ipquery.io/%s" % q, timeout=timeout, retries=0, proxy=proxy)
        d = _j(txt)
        loc = d.get("location") or {}
        if loc.get("country"):
            return {
                "country": loc.get("country"), "country_code": loc.get("country_code"),
                "city": loc.get("city"), "timezone": loc.get("timezone"),
                "lat": loc.get("latitude"), "lon": loc.get("longitude"),
                "isp": (d.get("isp") or {}).get("isp"),
            }
    except Exception:
        pass
    # 3) ipinfo.io (HTTPS)
    try:
        _, txt = http_get("https://ipinfo.io/%s/json" % q, timeout=timeout, retries=0, proxy=proxy)
        d = _j(txt)
        if d.get("country") and not d.get("error"):
            lat, lon = (None, None)
            if d.get("loc") and "," in d["loc"]:
                lat, lon = d["loc"].split(",", 1)
            return {
                "country": d.get("country"), "country_code": d.get("country"),
                "city": d.get("city"), "timezone": d.get("timezone"),
                "lat": lat, "lon": lon, "isp": d.get("org"),
            }
    except Exception:
        pass
    # 4) 最后兜底 ip-api.com（严格 TLS 模式下跳过）
    if not is_strict_tls():
        try:
            _, txt = http_get(
                "http://ip-api.com/json/%s?fields=status,message,country,countryCode,city,timezone,lat,lon,isp" % q,
                timeout=timeout, retries=0, proxy=proxy)
            d = _j(txt)
            if d.get("status") == "success":
                return {
                    "country": d.get("country"), "country_code": d.get("countryCode"),
                    "city": d.get("city"), "timezone": d.get("timezone"),
                    "lat": d.get("lat"), "lon": d.get("lon"), "isp": d.get("isp"),
                }
        except Exception:
            pass
    return {}


EGRESS_ENDPOINTS = [
    ("https://icanhazip.com", None),
    ("https://ifconfig.me/ip", None),
    ("https://ipinfo.io/ip", None),
    ("https://api.ipify.org", None),
    ("https://ipv4.icanhazip.com", None),
]


def get_egress_ip(timeout=DEFAULT_TIMEOUT, proxy=None):
    """返回 (ip, source_url)；收集多源，取众数。"""
    seen = {}
    for url, _ in EGRESS_ENDPOINTS:
        try:
            _, txt = http_get(url, timeout=timeout, retries=0, proxy=proxy)
            ip = txt.strip().splitlines()[0].strip()
            if re.match(r"^[0-9a-fA-F:.]+$", ip):
                seen.setdefault(ip, []).append(url)
        except Exception:
            continue
    if not seen:
        return None, None
    best = max(seen.items(), key=lambda kv: len(kv[1]))
    return best[0], best[1][0]


__all__ = [
    "_local_utc_offset", "get_dns_resolver", "env_consistency",
    "get_egress_geo", "EGRESS_ENDPOINTS", "get_egress_ip",
]
