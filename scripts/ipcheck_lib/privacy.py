# -*- coding: utf-8 -*-
"""privacy.py — 隐私保护与凭证脱敏工具。

职责：
- 代理 URL 脱敏（移除 user:pass，绝不进 stdout / JSON / 历史文件 / 日志）
- 错误信息与日志密钥脱敏（移除 query key/token、Authorization 头、已知环境变量密钥）
- 报告分享打码（--redact：隐藏目标 IP、出口 IP、本地 DNS 解析器 IP 与主机名）
- 用户私有缓存目录与最小文件权限（POSIX 0700/0600，避免多用户 /tmp 泄露或投毒）
- 代理协议校验与明文远程网关令牌告警判定
"""
import copy
import ipaddress
import os
import re
import urllib.parse

SENSITIVE_ENV_VARS = (
    "IPHUB_API_KEY",
    "ABUSEIPDB_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "IPINFO_TOKEN",
    "SCAMALYTICS_KEY",
    "IPHUB_TURNSTILE_TOKEN",
    "IPCHECK_GATEWAY_TOKEN",
    "GATEWAY_TOKEN",
    "MAXMIND_LICENSE_KEY",
)

_QS_SECRET_RE = re.compile(
    r"([?&](?:token|key|api_?key|license_key|access_token|secret|password|passwd|auth)=)[^&\s\"'<>)\]]+",
    re.I,
)
_AUTH_HDR_RE = re.compile(
    r"(\b(?:Bearer|Basic|X-Key|x-apikey|Authorization)\b\s*[: ]\s*)[^\s\"',;]+",
    re.I,
)
_URL_CRED_RE = re.compile(
    r"(\b(?:https?|socks5h?|socks4a?)://)([^/\s@]+)@",
    re.I,
)


def sanitize_proxy(url):
    """脱敏代理 URL 中的认证凭据：http://user:pass@host:8080 -> http://***@host:8080。"""
    if not url:
        return url
    s = str(url).strip()
    if s.lower() in ("direct", "本机"):
        return s
    return _URL_CRED_RE.sub(r"\1***@", s)


def _collect_env_secrets():
    secrets = []
    for name in SENSITIVE_ENV_VARS:
        val = os.environ.get(name, "").strip()
        if val and len(val) >= 4:
            secrets.append(val)
    px = os.environ.get("IPCHECK_PROXY", "").strip()
    if px:
        try:
            u = urllib.parse.urlparse(px)
            if u.password and len(u.password) >= 3:
                secrets.append(u.password)
        except Exception:
            pass
    # 按长度降序，避免短串误截断长串
    secrets.sort(key=len, reverse=True)
    return secrets


def redact_secrets(text, extra_secrets=None):
    """从日志/错误字符串中移除密钥、Token 与代理密码。"""
    if text is None:
        return None
    s = str(text)
    s = _URL_CRED_RE.sub(r"\1***@", s)
    s = _QS_SECRET_RE.sub(r"\1***", s)
    s = _AUTH_HDR_RE.sub(r"\1***", s)
    extras = list(extra_secrets or ()) + _collect_env_secrets()
    for sec in extras:
        if sec and len(sec) >= 4:
            s = s.replace(sec, "***")
            q = urllib.parse.quote(sec, safe="")
            if q != sec:
                s = s.replace(q, "***")
    return s


def check_proxy_scheme(proxy):
    """校验代理协议：支持 http / https / socks5 / socks5h（socks5h 远端解析 DNS，推荐防泄漏）。"""
    if not proxy:
        return None
    s = str(proxy).strip()
    if not s:
        return None
    u = urllib.parse.urlparse(s)
    scheme = (u.scheme or "").lower()
    if scheme in ("socks", "socks4", "socks4a"):
        raise ValueError(
            "不支持 %s 代理（%s）；请改用 socks5h:// / socks5:// 或 http:// 代理"
            % (scheme, sanitize_proxy(s))
        )
    if scheme not in ("http", "https", "socks5", "socks5h"):
        raise ValueError("不支持的代理协议: %s（支持 http://、https://、socks5://、socks5h://）" % (scheme or "(空)"))
    if not u.hostname:
        raise ValueError("代理地址缺少主机名: %s" % sanitize_proxy(s))
    return s


def is_loopback_url(url):
    """判断 URL 是否指向本机环回地址（用于告警明文 HTTP 传输令牌）。"""
    try:
        host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    except Exception:
        return False
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def mask_ip(ip):
    """对 IP 做可分享打码：IPv4 -> a.b.*.*；IPv6 -> x:y:*:*。非 IP 原样返回。"""
    if not ip:
        return ip
    s = str(ip).strip()
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return s
    if addr.version == 4:
        parts = addr.exploded.split(".")
        return "%s.%s.*.*" % (parts[0], parts[1])
    hextets = addr.exploded.split(":")
    return "%s:%s:*:*" % (hextets[0].lstrip("0") or "0", hextets[1].lstrip("0") or "0")


def redact_agg(agg):
    """返回脱敏后的聚合结果副本（用于 --redact 安全分享）。"""
    out = copy.deepcopy(agg)
    raw_ip = out.get("ip")
    masked = mask_ip(raw_ip)
    out["ip"] = masked
    out["redacted"] = True

    net = out.get("network") or {}
    if net.get("hostname"):
        net["hostname"] = "[redacted]"
    reg = net.get("registry") or {}
    if reg.get("range"):
        reg["range"] = "[redacted]"
    rt = net.get("routing") or {}
    if rt.get("prefix"):
        rt["prefix"] = "[redacted]"

    env = out.get("env")
    if isinstance(env, dict):
        dns = env.get("dns")
        if isinstance(dns, dict) and dns.get("ip"):
            dns["ip"] = mask_ip(dns["ip"])

    if isinstance(out.get("probe"), dict):
        out["probe"] = redact_probe_data(out["probe"])

    for src in out.get("sources") or []:
        if src.get("error"):
            err = redact_secrets(src["error"])
            if raw_ip:
                err = err.replace(raw_ip, masked)
            src["error"] = err
        data = src.get("data")
        if isinstance(data, dict):
            for k in ("hostname", "start", "end", "prefix", "answer"):
                if k in data and data[k]:
                    data[k] = "[redacted]"
    return out


def redact_probe_data(data):
    """对 probe / node / compare 数据做出口 IP 与代理凭据脱敏。"""
    out = copy.deepcopy(data)
    if out.get("node"):
        out["node"] = sanitize_proxy(out["node"])
    if out.get("egress"):
        raw = out["egress"]
        m = mask_ip(raw)
        out["egress"] = m
        if out.get("guard"):
            out["guard"] = out["guard"].replace(raw, m)
    if isinstance(out.get("egress_samples"), list):
        out["egress_samples"] = [mask_ip(x) if x else x for x in out["egress_samples"]]
    if isinstance(out.get("nodes"), list):
        out["nodes"] = [redact_probe_data(n) for n in out["nodes"]]
    if out.get("best"):
        out["best"] = sanitize_proxy(out["best"])
    out["redacted"] = True
    return out


def _chmod_safe(path, mode):
    if os.name != "nt":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def private_cache_dir():
    """返回用户私有缓存目录（替代全局共享 /tmp，POSIX 设为 0700）。"""
    env_dir = os.environ.get("IPCHECK_CACHE_DIR", "").strip()
    if env_dir:
        d = env_dir
    elif os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        d = os.path.join(base, "ipcheck")
    else:
        xdg = os.environ.get("XDG_CACHE_HOME", "").strip() or os.path.join(os.path.expanduser("~"), ".cache")
        d = os.path.join(xdg, "ipcheck")
    try:
        os.makedirs(d, exist_ok=True)
        _chmod_safe(d, 0o700)
    except OSError:
        pass
    return d


def write_private_file(path, content, append=False):
    """写入敏感本地文件（缓存/历史），在 POSIX 上强制 0600 权限。"""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    if append:
        if os.name != "nt":
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(content)
            _chmod_safe(path, 0o600)
        else:
            with open(path, "a", encoding="utf-8") as f:
                f.write(content)
        return
    tmp = "%s.%d.tmp" % (path, os.getpid())
    if os.name != "nt":
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        _chmod_safe(tmp, 0o600)
    else:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(content)
    os.replace(tmp, path)
    _chmod_safe(path, 0o600)


__all__ = [
    "SENSITIVE_ENV_VARS",
    "sanitize_proxy",
    "redact_secrets",
    "check_proxy_scheme",
    "is_loopback_url",
    "mask_ip",
    "redact_agg",
    "redact_probe_data",
    "private_cache_dir",
    "write_private_file",
]
