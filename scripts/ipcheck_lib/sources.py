# -*- coding: utf-8 -*-
"""sources.py — 18 个 IP 情报源适配器与上游契约校验。"""
import ipaddress
import os
import re
import shutil
import socket
import threading
import time
import urllib.parse

from ipcheck_lib.http import _j, _to_int, http_get, http_post_json, is_strict_tls
from ipcheck_lib.privacy import private_cache_dir, redact_secrets, write_private_file

ALL_SOURCES = [
    "ipinfo", "ipapi", "ipwhois", "ipquery", "proxycheck", "scamalytics",
    "iphub", "abuseipdb", "stopforumspam", "blocklistde", "ipsum",
    "spamhaus", "virustotal", "dbip", "maxmind",
    "rdap", "ripe_bgp", "tor_exit",
]


def src_ipinfo(ip, timeout):
    token = os.environ.get("IPINFO_TOKEN", "").strip()
    headers = {"Authorization": "Bearer " + token} if token else None
    _, txt = http_get("https://ipinfo.io/%s/json" % urllib.parse.quote(ip, safe=":"),
                      headers=headers, timeout=timeout)
    d = _j(txt)
    if "bogon" in d or d.get("error"):
        err = d.get("error", {}).get("message") if isinstance(d.get("error"), dict) else d.get("error")
        raise RuntimeError(redact_secrets(err or "bogon"))
    lat, lon = (None, None)
    if d.get("loc") and "," in d["loc"]:
        lat, lon = d["loc"].split(",", 1)
    return {
        "country": d.get("country"), "region": d.get("region"),
        "city": d.get("city"), "lat": lat, "lon": lon,
        "timezone": d.get("timezone"), "asn_org": d.get("org"),
        "hostname": d.get("hostname"),
    }


def src_ipapi(ip, timeout):
    fields = ("status,message,country,countryCode,regionName,city,lat,lon,"
              "timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query")
    _, txt = http_get("http://ip-api.com/json/%s?fields=%s" % (ip, fields),
                      timeout=timeout)
    d = _j(txt)
    if d.get("status") != "success":
        raise RuntimeError(d.get("message") or "query failed")
    return {
        "country": d.get("country"), "country_code": d.get("countryCode"),
        "region": d.get("regionName"), "city": d.get("city"),
        "lat": d.get("lat"), "lon": d.get("lon"), "timezone": d.get("timezone"),
        "isp": d.get("isp"), "org": d.get("org"), "asn_org": d.get("as"),
        "asname": d.get("asname"), "hostname": d.get("reverse"),
        "proxy": d.get("proxy"), "hosting": d.get("hosting"),
        "mobile": d.get("mobile"),
    }


def src_ipwhois(ip, timeout):
    _, txt = http_get("https://ipwho.is/%s" % ip, timeout=timeout)
    d = _j(txt)
    if not d.get("success", True):
        raise RuntimeError(d.get("message") or "query failed")
    conn = d.get("connection") or {}
    return {
        "country": d.get("country"), "country_code": d.get("country_code"),
        "region": d.get("region"), "city": d.get("city"),
        "lat": d.get("latitude"), "lon": d.get("longitude"),
        "timezone": (d.get("timezone") or {}).get("id"),
        "isp": conn.get("isp"), "org": conn.get("org"),
        "asn": conn.get("asn"), "domain": conn.get("domain"),
    }


def src_ipquery(ip, timeout):
    """免 key 纯 HTTPS 源：ipquery.io（地理 + ASN + datacenter/vpn/proxy/mobile/tor 标签）。"""
    _, txt = http_get("https://api.ipquery.io/%s" % urllib.parse.quote(ip, safe=":"),
                      timeout=timeout)
    d = _j(txt)
    if not isinstance(d, dict) or not d:
        raise RuntimeError("ipquery 空/非对象响应")
    if d.get("error"):
        raise RuntimeError(str(d.get("error")))
    resp_ip = d.get("ip")
    if resp_ip:
        try:
            if ipaddress.ip_address(resp_ip) != ipaddress.ip_address(ip):
                raise RuntimeError("ipquery 返回 IP 不匹配（%s != %s）" % (resp_ip, ip))
        except ValueError:
            raise RuntimeError("ipquery 返回非法 IP 字段")
    loc = d.get("location") if isinstance(d.get("location"), dict) else {}
    isp_d = d.get("isp") if isinstance(d.get("isp"), dict) else {}
    risk = d.get("risk") if isinstance(d.get("risk"), dict) else {}
    if not loc and not risk and not isp_d:
        raise RuntimeError("ipquery 缺少 location/risk/isp 字段")
    asn = isp_d.get("asn")
    org = isp_d.get("org")
    asn_org = ("%s %s" % (asn, org)).strip() if (asn or org) else None
    return {
        "country": loc.get("country"),
        "country_code": loc.get("country_code"),
        "region": loc.get("state"),
        "city": loc.get("city"),
        "lat": loc.get("latitude"),
        "lon": loc.get("longitude"),
        "timezone": loc.get("timezone"),
        "isp": isp_d.get("isp"),
        "org": org,
        "asn": asn,
        "asn_org": asn_org,
        "proxy": risk.get("is_proxy"),
        "vpn": risk.get("is_vpn"),
        "hosting": risk.get("is_datacenter"),
        "mobile": risk.get("is_mobile"),
        "tor": risk.get("is_tor"),
        "risk": _to_int(risk.get("risk_score")),
    }


def src_proxycheck(ip, timeout):
    url = "https://proxycheck.io/v2/%s?vpn=1&asn=1&risk=1" % urllib.parse.quote(ip, safe=":")
    _, txt = http_get(url, timeout=timeout)
    d = _j(txt)
    if d.get("status") != "ok":
        raise RuntimeError(d.get("message") or "query failed")
    node = d.get(ip) or {}
    if not node:
        try:
            norm = ipaddress.ip_address(ip).compressed
            node = d.get(norm) or {}
        except ValueError:
            pass
    if not node:
        # proxycheck 有时把结果放在第一个非 status 键
        for k, v in d.items():
            if k != "status" and isinstance(v, dict):
                node = v
                break
    if not isinstance(node, dict) or not node:
        raise RuntimeError("proxycheck 返回空节点/无该 IP 结果")
    ptype = node.get("type")
    proxy = node.get("proxy")
    return {
        "proxy": (proxy == "yes") if proxy is not None else None,
        "type": ptype,
        "provider": node.get("provider"),
        "organisation": node.get("organisation"),
        "asn": node.get("asn"),
        "country": node.get("country"), "country_code": node.get("isocode"),
        "region": node.get("region"), "city": node.get("city"),
        "risk": node.get("risk"),
        "vpn": (str(ptype).lower() in ("vpn",)) if ptype else None,
        "hosting": (str(ptype).lower() in ("hosting", "business")) if ptype else None,
    }


_SCAM_BLOCK_MARKERS = (
    "just a moment", "cf-chl", "challenge-platform", "attention required",
    "captcha", "access denied", "has been denied", "request blocked", "blocked",
    "not available in your region", "unavailable in your region",
    "enable javascript and cookies", "are you a robot",
)


def parse_scamalytics_html(txt, ip=None):
    """解析 Scamalytics 网页；异常页面/字段缺失/越界一律报错（契约检测，绝不猜）。"""
    if not txt or not txt.strip():
        raise RuntimeError("页面为空")
    low = txt.lower()
    if any(k in low for k in _SCAM_BLOCK_MARKERS):
        raise RuntimeError("页面异常(验证码/拦截页)，未解析")
    m = re.search(r"Fraud Score\s*:?\s*(?:<[^>]*>\s*){0,3}(\d{1,3})", txt, re.I)
    if not m:
        raise RuntimeError("页面未解析到 Fraud Score（可能为错误页或改版）")
    score = int(m.group(1))
    if not (0 <= score <= 100):
        raise RuntimeError("Fraud Score 越界(%d)，页面异常" % score)
    m2 = re.search(r"(Very Low|Low|Medium|High|Very High)\s*Risk", txt, re.I)
    risk = m2.group(1).title() if m2 else None
    return {"fraud_score": score, "risk": risk, "via": "html", "contract": "ok"}


def src_scamalytics(ip, timeout):
    # 优先 API（若有 key），否则解析网页
    user = os.environ.get("SCAMALYTICS_USER", "").strip()
    key = os.environ.get("SCAMALYTICS_KEY", "").strip()
    if user and key:
        url = ("https://api11.scamalytics.com/v3/%s/?key=%s&ip=%s"
               % (urllib.parse.quote(user), urllib.parse.quote(key), urllib.parse.quote(ip, safe=":")))
        try:
            _, txt = http_get(url, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(redact_secrets(str(e), extra_secrets=(key, user)))
        d = _j(txt)
        sc = (d.get("scamalytics") or d.get("score") or {})
        score = _to_int(sc.get("scamalytics_score", d.get("scamalytics_score")))
        risk = sc.get("risk", d.get("risk"))
        if score is not None and not (0 <= score <= 100):
            raise RuntimeError("API 返回 Fraud Score 越界(%s)" % score)
        return {"fraud_score": score, "risk": risk, "via": "api"}

    _, txt = http_get("https://scamalytics.com/ip/%s" % urllib.parse.quote(ip, safe=":"),
                      timeout=timeout, headers={"Accept": "text/html"})
    return parse_scamalytics_html(txt, ip)


def src_iphub(ip, timeout):
    """有 key 走官方 v2 API；无 key 走网站游客接口 POST /api/lookup/ip。
    游客接口对高信誉出口直接出结果，对机房/VPN 出口可能返回 Turnstile 人机验证。"""
    key = os.environ.get("IPHUB_API_KEY", "").strip()
    api_err = None
    if key:
        try:
            _, txt = http_get("https://v2.api.iphub.info/ip/%s" % urllib.parse.quote(ip, safe=":"),
                              headers={"X-Key": key}, timeout=timeout)
            d = _j(txt)
            if d.get("error"):
                raise RuntimeError(str(d.get("error")))
            block = d.get("block")
            return {
                "block": block,
                "proxy": (block == 1) if block is not None else None,
                "tor": None, "hosting": None, "residential_proxy": None,
                "country_code": d.get("countryCode"), "isp": d.get("isp"),
                "asn": d.get("asn"), "via": "api",
            }
        except Exception as e:  # noqa: BLE001
            api_err = redact_secrets(str(e), extra_secrets=(key,))

    token = os.environ.get("IPHUB_TURNSTILE_TOKEN", "").strip() or None
    body = {"ip": ip, "apiKeyID": "guest", "cf-turnstile-response": token}
    _, txt = http_post_json("https://iphub.info/api/lookup/ip", body, headers={
        "Origin": "https://iphub.info", "Referer": "https://iphub.info/"}, timeout=timeout)
    d = _j(txt)
    if d.get("success"):
        data = d.get("data", {}) or {}
        pt = data.get("proxyType") or {}
        block = data.get("block")
        return {
            "block": block,
            "proxy": bool(pt.get("proxy")) or (block == 1),
            "tor": pt.get("tor"),
            "hosting": pt.get("hosting"),
            "residential_proxy": pt.get("residentialProxy"),
            "relay": pt.get("relay"),
            "cloud_gaming": pt.get("cloudGaming"),
            "country_code": data.get("countryCode"),
            "country": data.get("countryName"),
            "isp": data.get("isp"), "asn": data.get("asn"),
            "hostname": data.get("hostname"), "via": "guest",
        }
    if d.get("captchaRequired"):
        hint = ("需人机验证(Turnstile)：配 IPHUB_API_KEY，或运行 scripts/iphub_browser.py <IP>，"
                "或设 IPHUB_TURNSTILE_TOKEN（详见 README）")
        if api_err:
            hint += "（注：提供的 API Key 调用失败：%s）" % api_err
        raise RuntimeError(hint)
    raise RuntimeError(redact_secrets(d.get("error") or d.get("message") or "iphub 查询失败"))


def src_abuseipdb(ip, timeout):
    key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not key:
        raise RuntimeError("需免费 ABUSEIPDB_API_KEY（网页人工可查，程序化被 Cloudflare 拦，注册免费 1000/天）")
    url = ("https://api.abuseipdb.com/api/v2/check?ipAddress=%s"
           "&maxAgeInDays=90&verbose=true" % urllib.parse.quote(ip))
    _, txt = http_get(url, headers={"Key": key, "Accept": "application/json"},
                      timeout=timeout)
    d = _j(txt).get("data", {})
    return {
        "abuse_confidence": d.get("abuseConfidenceScore"),
        "total_reports": d.get("totalReports"),
        "num_distinct_users": d.get("numDistinctUsers"),
        "last_reported": d.get("lastReportedAt"),
        "usage_type": d.get("usageType"),
        "domain": d.get("domain"), "isp": d.get("isp"),
        "country_code": d.get("countryCode"),
        "is_tor": d.get("isTor"),
    }


def src_stopforumspam(ip, timeout):
    """免 key：垃圾信息/滥用举报频率。"""
    _, txt = http_get("https://api.stopforumspam.org/api?ip=%s&json" % urllib.parse.quote(ip),
                      timeout=timeout)
    d = _j(txt)
    if not isinstance(d, dict) or d.get("success") not in (1, "1", True):
        raise RuntimeError("SFP 返回失败/异常")
    node = d.get("ip") or {}
    if not isinstance(node, dict) or not node:
        raise RuntimeError("SFP 缺少 ip 字段")
    return {
        "frequency": _to_int(node.get("frequency")),
        "appears": _to_int(node.get("appears")),
        "lastseen": node.get("lastseen"),
        "confidence": _to_int(node.get("confidence")),
    }


def src_blocklistde(ip, timeout):
    """免 key：blocklist.de 攻击举报数。"""
    _, txt = http_get("https://api.blocklist.de/api.php?ip=%s&format=json" % urllib.parse.quote(ip),
                      timeout=timeout)
    d = _j(txt)
    if not isinstance(d, dict) or ("attacks" not in d and "reports" not in d):
        raise RuntimeError("blocklist.de 响应缺少 attacks/reports")
    return {"attacks": _to_int(d.get("attacks")), "reports": _to_int(d.get("reports"))}


_IPSUM_LOCK = threading.Lock()
_IPSUM_DATA = None
_IPSUM_TS = 0.0
_IPSUM_TTL = 12 * 3600


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))


def _looks_ip(s):
    try:
        ipaddress.ip_address((s or "").strip())
        return True
    except ValueError:
        return False


def _load_ipsum(timeout, refresh=False):
    """下载并缓存 IPsum 名单到用户私有目录（不再写全局 /tmp）。线程安全。"""
    global _IPSUM_DATA, _IPSUM_TS
    with _IPSUM_LOCK:
        now = time.time()
        if not refresh and _IPSUM_DATA is not None and now - _IPSUM_TS < _IPSUM_TTL:
            return _IPSUM_DATA, _IPSUM_TS
        cache = os.path.join(private_cache_dir(), "ipcheck_ipsum.txt")
        text = None
        ts = None
        if not refresh and os.path.exists(cache) and now - os.path.getmtime(cache) < _IPSUM_TTL:
            try:
                with open(cache, "r", encoding="utf-8") as f:
                    text = f.read()
                ts = os.path.getmtime(cache)
            except Exception:
                text = None
        if text is None:
            _, text = http_get("https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
                               timeout=max(timeout, 30))
            ts = now
            try:
                write_private_file(cache, text)
            except Exception:
                pass
        data = {}
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                try:
                    data[parts[0]] = int(parts[1])
                except ValueError:
                    continue
        low = text[:300].lower()
        if "<html" in low or "<!doctype" in low or not data:
            raise RuntimeError("IPsum 名单异常(HTML/错误页或空)，本次不采信")
        _IPSUM_DATA, _IPSUM_TS = data, ts
        return data, ts


def src_ipsum(ip, timeout, refresh=False):
    """免 key：IPsum 聚合黑名单是否命中及命中条数（回传名单实际取得时间）。"""
    data, ts = _load_ipsum(timeout, refresh)
    score = data.get(ip)
    return {"listed": score is not None, "score": score or 0, "total_ips": len(data),
            "list_fetched_at": _iso(ts), "from_list_cache": (time.time() - ts) > 5}


def _dns_query_a(name, timeout):
    """在独立线程里做 DNS A 查询并限时等待，避免改全局 socket 超时（线程安全）。"""
    box = {}

    def worker():
        try:
            box["a"] = socket.gethostbyname(name)
        except Exception as e:  # noqa: BLE001
            box["e"] = e

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout)
    if "a" in box:
        return box["a"]
    if "e" in box:
        raise box["e"]
    raise socket.timeout("dns timeout")


def _doh_query_a(name, timeout):
    """公共 DoH 查 A（系统 DNS 被 Fake-IP 劫持或严格 TLS 模式时使用）。"""
    q = urllib.parse.quote(name)
    endpoints = [
        ("https://dns.google/resolve?name=%s&type=A" % q, "application/dns-json"),
        ("https://cloudflare-dns.com/dns-query?name=%s&type=A" % q, "application/dns-json"),
    ]
    for url, acc in endpoints:
        try:
            _, txt = http_get(url, headers={"Accept": acc}, timeout=min(timeout, 10), retries=0)
            d = _j(txt)
            for a in (d.get("Answer") or []):
                if a.get("type") == 1 and a.get("data"):
                    return "a", a["data"].strip()
            if d.get("Status") == 3:
                return "nxdomain", None
        except Exception:
            continue
    return None, None


def _classify_spamhaus_answer(ans, via):
    malicious_codes = {"127.0.0.2": "SBL", "127.0.0.3": "XBL/CSS", "127.0.0.9": "DROP"}
    policy_codes = {"127.0.0.4": "PBL", "127.0.0.5": "PBL", "127.0.0.6": "PBL",
                    "127.0.0.7": "PBL", "127.0.0.10": "PBL", "127.0.0.11": "PBL"}
    malicious = policy = False
    if ans in malicious_codes:
        zones = [malicious_codes[ans]]
        malicious = True
    elif ans in policy_codes:
        zones = [policy_codes[ans]]
        policy = True
    else:
        zones = ["UNKNOWN"]
    return {"listed": True, "zones": zones, "malicious": malicious,
            "policy": policy, "answer": ans, "via": via}


def src_spamhaus(ip, timeout):
    """免 key：Spamhaus ZEN DNSBL（SBL/XBL/PBL，权威反垃圾/被入侵源名单）。"""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        raise RuntimeError("非法 IP")
    if a.version != 4:
        raise RuntimeError("Spamhaus DNSBL 仅支持 IPv4")
    rev = ".".join(reversed(ip.split("."))) + ".zen.spamhaus.org"

    # 严格 TLS 模式：不向本机 UDP DNS 明文发送被查 IP，直接走加密 DoH（仅采信正命中）
    if is_strict_tls():
        kind, doh_ip = _doh_query_a(rev, timeout)
        if kind == "a" and doh_ip and doh_ip.startswith("127.0.0."):
            return _classify_spamhaus_answer(doh_ip, "doh(严格TLS)")
        raise RuntimeError("严格 TLS 模式仅通过 DoH 查询且公网解析器否定不具权威性；结果未知（可配 ABUSEIPDB_API_KEY）")

    try:
        ans = _dns_query_a(rev, min(timeout, 8))
    except socket.gaierror as e:
        code = getattr(e, "errno", None)
        if code is None and getattr(e, "args", None) and isinstance(e.args[0], int):
            code = e.args[0]
        notfound = {getattr(socket, "EAI_NONAME", None), getattr(socket, "EAI_NODATA", None), 11001}
        notfound.discard(None)
        if code in notfound:
            return {"listed": False, "zones": [], "answer": None, "via": "system"}
        raise RuntimeError("Spamhaus DNS 解析失败(%s)，结果未知（不能当作未上榜）" % code)
    except socket.timeout:
        raise RuntimeError("Spamhaus DNS 查询超时，结果未知（不能当作未上榜）")
    via = "system"
    if ans.startswith("127.255.255."):
        raise RuntimeError("Spamhaus 拒绝当前 DNS 出口（公共解析器/超量）；若为 Fake-IP 请关闭或改用 ISP DNS")
    if not ans.startswith("127.0.0."):
        kind, doh_ip = _doh_query_a(rev, timeout)
        if kind == "a" and doh_ip and doh_ip.startswith("127.0.0."):
            ans = doh_ip
            via = "doh(公网解析器)"
        elif kind == "a" and doh_ip and doh_ip.startswith("127.255.255."):
            raise RuntimeError("系统DNS为Fake-IP(%s)，DoH 也被 Spamhaus 拒绝；结果未知"
                               "（关闭 Fake-IP/改用 ISP DNS，或配 ABUSEIPDB_API_KEY）" % ans)
        else:
            raise RuntimeError("系统DNS为Fake-IP(%s)，公网DoH无法给出权威结论；结果未知"
                               "（关闭 Fake-IP/改用 ISP DNS，或配 ABUSEIPDB_API_KEY）" % ans)
    return _classify_spamhaus_answer(ans, via)


def src_virustotal(ip, timeout):
    """可选 key：VirusTotal 70+ 引擎聚合判定（免费 key 限速 4/分）。"""
    key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not key:
        raise RuntimeError("未配置 VIRUSTOTAL_API_KEY（免费注册可查 70+ 引擎）")
    _, txt = http_get("https://www.virustotal.com/api/v3/ip_addresses/%s" % urllib.parse.quote(ip, safe=":"),
                      headers={"x-apikey": key}, timeout=timeout)
    d = _j(txt).get("data", {}).get("attributes", {})
    st = d.get("last_analysis_stats") or {}
    return {
        "malicious": st.get("malicious"), "suspicious": st.get("suspicious"),
        "harmless": st.get("harmless"), "undetected": st.get("undetected"),
        "reputation": d.get("reputation"), "as_owner": d.get("as_owner"),
    }


def src_dbip(ip, timeout):
    """免 key：DB-IP 免费 GeoIP API（正规 IP 数据商，地理交叉校验）。"""
    _, txt = http_get("https://api.db-ip.com/v2/free/%s" % urllib.parse.quote(ip, safe=":"),
                      timeout=timeout)
    d = _j(txt)
    if not isinstance(d, dict):
        raise RuntimeError("DB-IP 非对象响应")
    if d.get("error"):
        raise RuntimeError(str(d.get("error")))
    if not d.get("countryCode") and not d.get("countryName"):
        raise RuntimeError("DB-IP 缺少地理字段")
    return {
        "country": d.get("countryName"), "country_code": d.get("countryCode"),
        "region": d.get("stateProv"), "city": d.get("city"),
    }


_MMDB_CACHE = {}


def _ascii_path(path):
    """maxminddb 的 C 扩展在 Windows 上无法打开非 ASCII 路径；转 8.3 短路径或拷到私有 ASCII 路径。"""
    if path.isascii():
        return path
    if os.name == "nt":
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(32768)
            n = ctypes.windll.kernel32.GetShortPathNameW(path, buf, 32768)
            if n and buf.value and buf.value.isascii():
                return buf.value
        except Exception:
            pass
    try:
        dst_dir = private_cache_dir()
        dst = os.path.join(dst_dir, "ipcheck_geolite.mmdb")
        if dst.isascii():
            if (not os.path.exists(dst)) or os.path.getmtime(dst) < os.path.getmtime(path):
                shutil.copyfile(path, dst)
            return dst
    except Exception:
        pass
    return path


def _maxmind_path():
    p = os.environ.get("GEOIP2_MMDB", "").strip()
    if p and os.path.exists(p):
        return p
    base = os.path.dirname(os.path.abspath(__file__))
    for name in ("GeoLite2-City.mmdb", "GeoLite2-Country.mmdb"):
        cand = os.path.normpath(os.path.join(base, "..", "data", name))
        if os.path.exists(cand):
            return cand
    return None


def src_maxmind(ip, timeout):
    """可选：MaxMind GeoLite2 本地库（最权威地理）。需 .mmdb + maxminddb 库。"""
    path = _maxmind_path()
    if not path:
        raise RuntimeError("未配置 MaxMind：运行 scripts/setup_geoip.py --license-key KEY 下载库，或设 GEOIP2_MMDB")
    try:
        import maxminddb
    except Exception:
        raise RuntimeError("需先安装 maxminddb：pip install maxminddb")
    reader = _MMDB_CACHE.get(path)
    if reader is None:
        reader = maxminddb.open_database(_ascii_path(path))
        _MMDB_CACHE[path] = reader
    rec = reader.get(ip) or {}
    if not rec:
        raise RuntimeError("库中无此 IP")
    country = (rec.get("country") or {}).get("names", {}).get("en")
    cc = (rec.get("country") or {}).get("iso_code") or (rec.get("registered_country") or {}).get("iso_code")
    subs = rec.get("subdivisions") or []
    region = (subs[0].get("names", {}).get("en") if subs else None)
    city = (rec.get("city") or {}).get("names", {}).get("en")
    loc = rec.get("location") or {}
    traits = rec.get("traits") or {}
    return {
        "country": country, "country_code": cc, "region": region, "city": city,
        "lat": loc.get("latitude"), "lon": loc.get("longitude"),
        "timezone": loc.get("time_zone"),
        "asn": traits.get("autonomous_system_number"),
        "asn_org": traits.get("autonomous_system_organization"),
    }


def src_rdap(ip, timeout):
    """免 key：RIR RDAP 登记信息。契约：空/错误/范围不覆盖/无 handle 均报错。"""
    _, txt = http_get("https://rdap.org/ip/%s" % urllib.parse.quote(ip, safe=":"),
                      headers={"Accept": "application/rdap+json"}, timeout=max(timeout, 15))
    d = _j(txt)
    if not isinstance(d, dict) or not d:
        raise RuntimeError("RDAP 空响应")
    if d.get("errorCode"):
        raise RuntimeError(d.get("title") or "RDAP 查询失败")
    start, end = d.get("startAddress"), d.get("endAddress")
    if not start or not end:
        raise RuntimeError("RDAP 缺地址范围，无法确认归属")
    try:
        s, e, q = ipaddress.ip_address(start), ipaddress.ip_address(end), ipaddress.ip_address(ip)
        if s.version != q.version or not (s <= q <= e):
            raise RuntimeError("RDAP 范围不覆盖目标 IP（%s-%s 不含 %s）" % (start, end, ip))
    except ValueError:
        raise RuntimeError("RDAP 地址范围非法")
    if not d.get("handle") and not d.get("name"):
        raise RuntimeError("RDAP 无 handle/name，无有效数据")
    org = None
    for ent in (d.get("entities") or []):
        if "registrant" in (ent.get("roles") or []):
            vc = ent.get("vcardArray") or []
            for item in (vc[1] if len(vc) > 1 else []):
                if item and item[0] == "fn":
                    org = item[3]
                    break
            if org:
                break
    return {"handle": d.get("handle"), "name": d.get("name"),
            "start": start, "end": end, "country": d.get("country"),
            "status": d.get("status"), "type": d.get("type"), "org": org,
            "range_covers": True}


def src_ripe_bgp(ip, timeout):
    """免 key：RIPEstat BGP 路由归属。契约：状态异常/前缀不覆盖/announced 无 ASN 均报错；保留多起源 ASN。"""
    _, txt = http_get("https://stat.ripe.net/data/prefix-overview/data.json?resource=%s" % urllib.parse.quote(ip, safe=":"),
                      timeout=timeout)
    raw = _j(txt)
    if not isinstance(raw, dict):
        raise RuntimeError("RIPEstat 空/非对象响应")
    status = raw.get("status") or raw.get("data_call_status")
    if status and status not in ("ok", "supported"):
        raise RuntimeError("RIPEstat 状态异常:%s" % status)
    d = raw.get("data") or {}
    prefix = d.get("resource")
    asns = d.get("asns") or []
    if not prefix:
        raise RuntimeError("RIPEstat 缺前缀")
    try:
        if ipaddress.ip_address(ip) not in ipaddress.ip_network(prefix, strict=False):
            raise RuntimeError("BGP 前缀不覆盖目标 IP（%s 不含 %s）" % (prefix, ip))
    except ValueError:
        raise RuntimeError("RIPEstat 前缀非法")
    if d.get("announced") and not asns:
        raise RuntimeError("RIPEstat announced 但无起源 ASN")
    first = asns[0] if asns else {}
    return {"announced": d.get("announced"), "prefix": prefix,
            "asns": [{"asn": a.get("asn"), "holder": a.get("holder")} for a in asns],
            "origin_asn": first.get("asn"), "origin_holder": first.get("holder")}


_TOR_LOCK = threading.Lock()
_TOR_DATA = None
_TOR_TS = 0.0
_TOR_TTL = 12 * 3600


def _load_tor(timeout, refresh=False):
    global _TOR_DATA, _TOR_TS
    with _TOR_LOCK:
        now = time.time()
        if not refresh and _TOR_DATA is not None and now - _TOR_TS < _TOR_TTL:
            return _TOR_DATA, _TOR_TS
        _, txt = http_get("https://check.torproject.org/torbulkexitlist", timeout=max(timeout, 20))
        low = txt[:300].lower()
        if "<html" in low or "<!doctype" in low:
            raise RuntimeError("Tor 名单异常(HTML/错误页)，本次不采信")
        s = set(line.strip() for line in txt.splitlines() if _looks_ip(line))
        if len(s) < 50:
            raise RuntimeError("Tor 名单异常(有效 IP 过少:%d)，本次不采信" % len(s))
        _TOR_DATA, _TOR_TS = s, now
        return s, now


def src_tor_exit(ip, timeout, refresh=False):
    """免 key：Tor 官方出口名单（某时点）。未命中≠不是任何代理。"""
    s, ts = _load_tor(timeout, refresh)
    try:
        norm = ipaddress.ip_address(ip).compressed
    except ValueError:
        norm = ip
    return {"is_tor": (ip in s) or (norm in s), "total": len(s),
            "list_fetched_at": _iso(ts), "from_list_cache": (time.time() - ts) > 5}


SOURCES = {
    "ipinfo": src_ipinfo,
    "ipapi": src_ipapi,
    "ipwhois": src_ipwhois,
    "ipquery": src_ipquery,
    "proxycheck": src_proxycheck,
    "scamalytics": src_scamalytics,
    "iphub": src_iphub,
    "abuseipdb": src_abuseipdb,
    "stopforumspam": src_stopforumspam,
    "blocklistde": src_blocklistde,
    "ipsum": src_ipsum,
    "spamhaus": src_spamhaus,
    "virustotal": src_virustotal,
    "dbip": src_dbip,
    "maxmind": src_maxmind,
    "rdap": src_rdap,
    "ripe_bgp": src_ripe_bgp,
    "tor_exit": src_tor_exit,
}


def set_only_sources(names):
    """运行时覆盖启用的源（供 gateway --only 使用）。"""
    global ALL_SOURCES
    ALL_SOURCES = list(names)


__all__ = [
    "ALL_SOURCES", "src_ipinfo", "src_ipapi", "src_ipwhois", "src_ipquery",
    "src_proxycheck", "src_scamalytics", "src_iphub", "src_abuseipdb",
    "src_stopforumspam", "src_blocklistde", "_IPSUM_LOCK", "_IPSUM_DATA",
    "_IPSUM_TS", "_IPSUM_TTL", "_load_ipsum", "src_ipsum", "_dns_query_a",
    "src_spamhaus", "src_virustotal", "src_dbip", "_MMDB_CACHE", "_ascii_path",
    "_maxmind_path", "src_maxmind", "src_rdap", "src_ripe_bgp", "_TOR_LOCK",
    "_TOR_DATA", "_TOR_TS", "_TOR_TTL", "_load_tor", "src_tor_exit", "_iso",
    "_looks_ip", "parse_scamalytics_html", "_doh_query_a", "SOURCES",
    "set_only_sources",
]
