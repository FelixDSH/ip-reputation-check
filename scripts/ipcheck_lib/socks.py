# -*- coding: utf-8 -*-
"""socks.py — 纯标准库 RFC 1928 / RFC 1929 SOCKS5 与 SOCKS5h 客户端。

零第三方依赖，支持：
- socks5://[user:pass@]host:port   （本机解析目标域名后经代理连接）
- socks5h://[user:pass@]host:port  （目标域名交给代理远端解析，防止本机 DNS 泄漏）
- 完整 TLS SNI 与证书校验（ssl.create_default_context）
- 无缝接入 urllib.request.build_opener(...)
"""
import http.client
import socket
import ssl
import struct
import urllib.parse
import urllib.request

from ipcheck_lib.privacy import sanitize_proxy

_REPLY_ERR = {
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("SOCKS5 代理提前关闭连接")
        buf.extend(chunk)
    return bytes(buf)


def socks5_connect(proxy_url, target_host, target_port, timeout=12):
    """建立到 (target_host, target_port) 的 SOCKS5/SOCKS5h TCP 隧道，返回已连接 socket。"""
    u = urllib.parse.urlparse(proxy_url)
    scheme = (u.scheme or "").lower()
    if scheme not in ("socks5", "socks5h"):
        raise ValueError("非 SOCKS5 代理协议: %s" % scheme)
    phost = u.hostname
    pport = u.port or 1080
    if not phost:
        raise ValueError("SOCKS5 代理缺少主机名: %s" % sanitize_proxy(proxy_url))
    remote_dns = (scheme == "socks5h")
    user = urllib.parse.unquote(u.username) if u.username is not None else None
    pwd = urllib.parse.unquote(u.password) if u.password is not None else None

    sock = socket.create_connection((phost, pport), timeout=timeout)
    try:
        sock.settimeout(timeout)
        # 1) 握手：协商认证方式（0x00 无认证；若有凭据同时提供 0x02 用户名密码）
        methods = b"\x00\x02" if (user is not None) else b"\x00"
        sock.sendall(struct.pack("!BB", 5, len(methods)) + methods)
        ver, chosen = _recv_exact(sock, 2)
        if ver != 5:
            raise OSError("SOCKS5 握手失败: 服务端版本 %d" % ver)
        if chosen == 0xFF:
            raise OSError("SOCKS5 代理拒绝支持的认证方式（%s）" % sanitize_proxy(proxy_url))

        # 2) RFC 1929 用户名/密码认证
        if chosen == 0x02:
            if user is None:
                raise OSError("SOCKS5 代理要求用户名密码认证（%s）" % sanitize_proxy(proxy_url))
            ub = user.encode("utf-8")
            pb = (pwd or "").encode("utf-8")
            if len(ub) > 255 or len(pb) > 255:
                raise ValueError("SOCKS5 用户名或密码超过 255 字节")
            sock.sendall(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
            aver, astatus = _recv_exact(sock, 2)
            if aver != 1 or astatus != 0:
                raise OSError("SOCKS5 认证失败（%s）" % sanitize_proxy(proxy_url))
        elif chosen != 0x00:
            raise OSError("SOCKS5 不支持的认证方式: 0x%02x" % chosen)

        # 3) CONNECT 请求
        addr_payload = None
        if not remote_dns:
            try:
                addr_payload = b"\x01" + socket.inet_pton(socket.AF_INET, target_host)
            except OSError:
                try:
                    addr_payload = b"\x04" + socket.inet_pton(socket.AF_INET6, target_host)
                except OSError:
                    # 非字面 IP：本机解析成 IPv4/IPv6
                    infos = socket.getaddrinfo(target_host, target_port, type=socket.SOCK_STREAM)
                    af, _, _, _, sockaddr = infos[0]
                    if af == socket.AF_INET:
                        addr_payload = b"\x01" + socket.inet_pton(socket.AF_INET, sockaddr[0])
                    else:
                        addr_payload = b"\x04" + socket.inet_pton(socket.AF_INET6, sockaddr[0])
        if addr_payload is None:
            # socks5h：直接发送域名（ATYP=0x03），避免本机 DNS 泄漏
            hb = target_host.encode("idna")
            if len(hb) > 255:
                raise ValueError("目标主机名过长")
            addr_payload = b"\x03" + bytes([len(hb)]) + hb

        sock.sendall(b"\x05\x01\x00" + addr_payload + struct.pack("!H", int(target_port)))
        rver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if rver != 5:
            raise OSError("SOCKS5 响应版本异常: %d" % rver)
        if rep != 0:
            raise OSError("SOCKS5 连接目标失败(%s): %s" % (
                sanitize_proxy(proxy_url), _REPLY_ERR.get(rep, "code %d" % rep)))
        if atyp == 1:
            _recv_exact(sock, 4 + 2)
        elif atyp == 3:
            alen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, alen + 2)
        elif atyp == 4:
            _recv_exact(sock, 16 + 2)
        else:
            raise OSError("SOCKS5 未知绑定地址类型: %d" % atyp)
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


class _SocksHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, proxy_url=None, **kwargs):
        super().__init__(host, port=port, timeout=timeout, **kwargs)
        self._proxy_url = proxy_url

    def connect(self):
        t = None if self.timeout is socket._GLOBAL_DEFAULT_TIMEOUT else self.timeout
        self.sock = socks5_connect(self._proxy_url, self.host, self.port, timeout=t or 12)


class _SocksHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 context=None, proxy_url=None, **kwargs):
        super().__init__(host, port=port, timeout=timeout, context=context, **kwargs)
        self._proxy_url = proxy_url

    def connect(self):
        t = None if self.timeout is socket._GLOBAL_DEFAULT_TIMEOUT else self.timeout
        raw = socks5_connect(self._proxy_url, self.host, self.port, timeout=t or 12)
        try:
            ctx = self._context or ssl.create_default_context()
            self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            try:
                raw.close()
            except Exception:
                pass
            raise


class Socks5HTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, proxy_url):
        super().__init__()
        self._proxy_url = proxy_url

    def http_open(self, req):
        return self.do_open(
            lambda host, **kw: _SocksHTTPConnection(host, proxy_url=self._proxy_url, **kw), req)


class Socks5HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, proxy_url, context=None):
        super().__init__(context=context or ssl.create_default_context())
        self._proxy_url = proxy_url

    def https_open(self, req):
        return self.do_open(
            lambda host, **kw: _SocksHTTPSConnection(
                host, context=self._context, proxy_url=self._proxy_url, **kw), req)


def build_proxy_opener(proxy=None, context=None):
    """统一构建支持 HTTP/HTTPS/SOCKS5/SOCKS5h 的 urllib Opener。"""
    ctx = context or ssl.create_default_context()
    if proxy:
        scheme = (urllib.parse.urlparse(proxy).scheme or "").lower()
        if scheme in ("socks5", "socks5h"):
            return urllib.request.build_opener(
                urllib.request.ProxyHandler({}),  # 禁用系统默认代理，避免覆盖 SOCKS5 目标主机
                Socks5HTTPHandler(proxy),
                Socks5HTTPSHandler(proxy, context=ctx),
            )
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
            urllib.request.HTTPSHandler(context=ctx),
        )
    return urllib.request.build_opener(
        urllib.request.ProxyHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )


__all__ = ["socks5_connect", "Socks5HTTPHandler", "Socks5HTTPSHandler", "build_proxy_opener"]
