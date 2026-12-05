# -*- coding: utf-8 -*-
"""cli.py — 命令行入口与所有子命令（check / myip / probe / node / compare / history / health / cache / doctor / watch / stability / open）。"""
import argparse
import concurrent.futures as cf
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.parse

from ipcheck_lib import cache as _cache
from ipcheck_lib import export as _export
from ipcheck_lib import probe as _probe
from ipcheck_lib import sources as _sources
from ipcheck_lib import webui as _webui
from ipcheck_lib.constants import DEFAULT_TIMEOUT, VERSION
from ipcheck_lib.csvio import _agg_to_row, compute_regions, write_csv
from ipcheck_lib.env import env_consistency, get_egress_geo, get_egress_ip
from ipcheck_lib.http import _j, http_get, is_strict_tls, set_http_options
from ipcheck_lib.privacy import (
    SENSITIVE_ENV_VARS, check_proxy_scheme, is_loopback_url, mask_ip,
    private_cache_dir, redact_agg, redact_probe_data, redact_secrets,
    sanitize_proxy, write_private_file,
)
from ipcheck_lib.render import (
    C, render_brief, render_env, render_json, render_platforms,
    render_regions, render_report,
)
from ipcheck_lib.scoring import check_ip


def _setup_console():
    """Windows 控制台默认 GBK，遇到 emoji/中文会 UnicodeEncodeError。
    启动时切 UTF-8 代码页并重配 stdout/stderr，保证任何终端都不崩。"""
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
            ctypes.windll.kernel32.SetConsoleCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


_MAX_CIDR_HOSTS = 256


def _expand_cidr(token, max_hosts=_MAX_CIDR_HOSTS):
    """展开 CIDR 网段为 IP 列表（安全上限默认 256，防止误扫超大网段）。"""
    net = ipaddress.ip_network(token, strict=False)
    if net.num_addresses > max_hosts:
        raise ValueError("CIDR 网段过大(%s 含 %d 个地址，上限 %d)" % (token, net.num_addresses, max_hosts))
    if net.num_addresses <= 2:
        return [str(ip) for ip in net]
    return [str(ip) for ip in net.hosts()]


def _extract_stdin_ips(text):
    """从标准输入文本中提取并去重所有合法 IP（用于日志/文本管道 `cat x.log | ipcheck -`）。"""
    return _webui._extract_valid_ips(text, max_count=1024)


def _resolve_target(raw, allow_resolve=False, strict_tls=False, timeout=DEFAULT_TIMEOUT):
    """校验 IP；若开启 --resolve，允许传入域名或 URL 并解析为公网 IP（Fake-IP / 严格 TLS 时走 DoH）。"""
    s = (raw or "").strip()
    try:
        ipaddress.ip_address(s)
        return s, None
    except ValueError:
        if not allow_resolve:
            raise
    if "://" in s:
        u = urllib.parse.urlparse(s)
        host = u.hostname or ""
    else:
        host = s.split("/", 1)[0].split(":", 1)[0]
    if not host:
        raise ValueError("非法目标: " + s)

    def _is_fakeip(ip_s):
        try:
            return ipaddress.ip_address(ip_s) in ipaddress.ip_network("198.18.0.0/15")
        except ValueError:
            return False

    if strict_tls:
        kind, doh_ip = _sources._doh_query_a(host, timeout)
        if kind == "a" and doh_ip:
            return doh_ip, host
        raise ValueError("严格 TLS 下 DoH 无法解析域名: " + host)

    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("无法解析域名: " + host)
    ip = infos[0][4][0]
    if _is_fakeip(ip):
        kind, doh_ip = _sources._doh_query_a(host, timeout)
        if kind == "a" and doh_ip:
            return doh_ip, host + " (via DoH)"
    return ip, host


def cmd_myip(args):
    proxy = getattr(args, "proxy", None) or os.environ.get("IPCHECK_PROXY", "").strip() or None
    if proxy:
        try:
            check_proxy_scheme(proxy)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
    strict = bool(getattr(args, "strict_tls", False))
    set_http_options(strict_tls=strict)
    try:
        ip, via = get_egress_ip(args.timeout, proxy=proxy)
        if not ip:
            print("无法获取出口 IP（所有回显源均失败）")
            return 2
        geo = get_egress_geo(ip, timeout=args.timeout, proxy=proxy)
        env = env_consistency(geo, proxy=proxy)
    finally:
        set_http_options(strict_tls=False)

    disp_ip = ip
    if getattr(args, "redact", False):
        disp_ip = mask_ip(ip)
        if isinstance(env.get("dns"), dict) and env["dns"].get("ip"):
            env = dict(env)
            env["dns"] = dict(env["dns"])
            env["dns"]["ip"] = mask_ip(env["dns"]["ip"])

    if args.json:
        payload = {"egress_ip": disp_ip, "via": via, "geo": geo, "env": env}
        if getattr(args, "redact", False):
            payload["redacted"] = True
        print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
    else:
        tag = "  [已脱敏]" if getattr(args, "redact", False) else ""
        print("当前出口 IP: " + disp_ip + "   (来源: " + str(via) + ")" + tag)
        if geo.get("country"):
            print("位置: %s %s   ISP: %s   时区: %s" % (
                geo.get("country"), geo.get("city") or "", geo.get("isp") or "", geo.get("timezone") or ""))
        print(render_env(env))
    return 0


def cmd_open(args):
    """一键打开网页并自动带上 IP（用于人工核验被 Cloudflare 拦的站点）。"""
    import webbrowser
    try:
        ipaddress.ip_address(args.ip)
    except ValueError:
        print("非法 IP: " + args.ip, file=sys.stderr)
        return 2
    urls = {
        "abuseipdb": "https://www.abuseipdb.com/check/%s" % args.ip,
        "iphub": "https://iphub.info/?ip=%s" % args.ip,
        "scamalytics": "https://scamalytics.com/ip/%s" % args.ip,
        "stopforumspam": "https://www.stopforumspam.com/search?q=%s" % args.ip,
    }
    if args.all:
        which = list(urls)
    elif args.which:
        which = [x.strip() for x in args.which.split(",") if x.strip()]
        bad = [x for x in which if x not in urls]
        if bad:
            print("未知站点: %s（可选: %s）" % (",".join(bad), ",".join(urls)), file=sys.stderr)
            return 2
    else:
        which = ["abuseipdb"]
    for name in which:
        u = urls[name]
        print("打开 %-14s %s" % (name, u))
        try:
            webbrowser.open(u)
        except Exception as e:  # noqa: BLE001
            print("  打不开浏览器，请手动访问上面的链接（%s）" % e, file=sys.stderr)
    return 0


def cmd_stability(args):
    color = not args.no_color and sys.stdout.isatty()
    c = C(color)

    if args.interactive:
        print(c.b("[第 1 步] 采样当前出口 IP ..."))
        ip1, via1 = get_egress_ip(args.timeout)
        if not ip1:
            print("无法获取出口 IP")
            return 2
        print("  当前出口 IP: " + c.cyan(ip1) + "  (来源 " + str(via1) + ")")
        print("\n现在请执行：断开当前网络 / 切换节点 / 重连代理，然后回到这里。")
        try:
            input("完成后按回车继续 ...")
        except EOFError:
            pass
        print(c.b("\n[第 2 步] 重连后再次采样 ..."))
        ip2, via2 = get_egress_ip(args.timeout)
        if not ip2:
            print("无法获取出口 IP")
            return 2
        print("  重连后 IP: " + c.cyan(ip2) + "  (来源 " + str(via2) + ")")

        stable = (ip1 == ip2)
        print("-" * 60)
        if stable:
            print(c.green("稳定性结论: 稳定 —— 断开重连前后出口 IP 一致 (%s)" % ip1))
        else:
            print(c.yellow("稳定性结论: 已变更 —— %s  ->  %s" % (ip1, ip2)))
        print("-" * 60)
        print(c.b("\n对重连后的 IP 做完整信誉检测："))
        agg = check_ip(ip2, only=args.only, timeout=args.timeout)
        print(render_report(agg, color=color))
        if args.json:
            print(render_json(agg))
        return 0

    ips = []
    print(c.b("连续采样出口 IP：%d 轮，间隔 %ds" % (args.rounds, args.interval)))
    for i in range(args.rounds):
        ip, via = get_egress_ip(args.timeout)
        ts = time.strftime("%H:%M:%S")
        if ip:
            ips.append(ip)
            print("  [%s] #%d  %s" % (ts, i + 1, ip))
        else:
            print("  [%s] #%d  采样失败" % (ts, i + 1))
        if i < args.rounds - 1:
            time.sleep(args.interval)
    uniq = sorted(set(ips))
    print("-" * 60)
    if len(uniq) == 1:
        print(c.green("稳定性结论: 稳定 —— 全部 %d 次采样均为 %s" % (len(ips), uniq[0])))
    elif len(uniq) == 0:
        print(c.red("稳定性结论: 全部采样失败"))
    else:
        print(c.yellow("稳定性结论: 漂移 —— 出现 %d 个不同出口 IP: %s" % (len(uniq), ", ".join(uniq))))
    if args.json:
        print(json.dumps({"samples": ips, "unique": uniq}, ensure_ascii=False, indent=2))
    return 0


def _parse_only(s):
    if not s:
        return None
    names = [x.strip() for x in re.split(r"[,\s]+", s) if x.strip()]
    bad = [n for n in names if n not in _sources.SOURCES]
    if bad:
        raise argparse.ArgumentTypeError("未知数据源: %s（可选: %s）"
                                         % (",".join(bad), ",".join(_sources.ALL_SOURCES)))
    return names


def gateway_check(ip, base, token=None, timeout=30):
    """通过自建网关查询（客户端无需任何源 key）。"""
    url = base.rstrip("/") + "/check?ip=" + urllib.parse.quote(ip)
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
        if base.lower().startswith("http://") and not is_loopback_url(base):
            print("⚠️ 警告：正通过明文 HTTP 向非本机网关(%s)发送访问令牌，建议改用 HTTPS 或 SSH 隧道。"
                  % sanitize_proxy(base), file=sys.stderr)
    status, txt = http_get(url, headers=headers, timeout=timeout, retries=0)
    return _j(txt)


def cmd_check(args):
    color = not args.no_color and sys.stdout.isatty()
    gw = (args.gateway or os.environ.get("IPCHECK_GATEWAY", "").strip() or None)
    gw_token = os.environ.get("IPCHECK_GATEWAY_TOKEN", "").strip() or None
    proxy = getattr(args, "proxy", None) or os.environ.get("IPCHECK_PROXY", "").strip() or None
    if proxy:
        try:
            check_proxy_scheme(proxy)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2

    raw_targets = []
    for item in (args.ips or []):
        if item == "-":
            raw_targets.extend(_extract_stdin_ips(sys.stdin.read()))
        else:
            raw_targets.append(item)
    if getattr(args, "file", None):
        try:
            with open(args.file, "r", encoding="utf-8-sig") as f:
                for line in f:
                    line = line.split("#")[0].strip()
                    if line:
                        raw_targets.append(line)
        except Exception as e:  # noqa: BLE001
            print("读取 --file 失败: %s" % e, file=sys.stderr)
            return 2
    if not raw_targets:
        print("请提供 IP（直接给参数、CIDR 网段、管道 `-` 或用 --file 列出）", file=sys.stderr)
        return 2

    allow_resolve = bool(getattr(args, "resolve", False))
    strict = bool(getattr(args, "strict_tls", False))
    no_cache = bool(getattr(args, "no_cache", False))
    do_redact = bool(getattr(args, "redact", False))
    workers = max(1, min(16, int(getattr(args, "workers", 1) or 1)))

    # 校验并解析目标列表（支持单 IP、CIDR 网段、可选 --resolve 域名/URL，自动去重）
    targets = []
    seen_ips = set()
    rc = 0
    for raw in raw_targets:
        if "/" in raw and "://" not in raw:
            try:
                for cip in _expand_cidr(raw):
                    if cip not in seen_ips:
                        seen_ips.add(cip)
                        targets.append((cip, None))
                continue
            except ValueError as e:
                print("跳过非法 CIDR: %s (%s)" % (raw, e), file=sys.stderr)
                rc = 2
                continue
        try:
            ip, resolved_from = _resolve_target(raw, allow_resolve=allow_resolve,
                                                strict_tls=strict, timeout=args.timeout)
            if ip not in seen_ips:
                seen_ips.add(ip)
                targets.append((ip, resolved_from))
        except Exception as e:  # noqa: BLE001
            print("跳过非法 IP: %s%s" % (raw, (" (%s)" % e) if allow_resolve else ""), file=sys.stderr)
            rc = 2

    def _run_one(item):
        ip, resolved_from = item
        if gw:
            agg = gateway_check(ip, gw, gw_token, timeout=max(args.timeout, 30))
        else:
            agg = check_ip(ip, only=args.only, timeout=args.timeout,
                           refresh=getattr(args, "refresh", False),
                           no_cache=no_cache)
        if resolved_from:
            agg["resolved_from"] = resolved_from
        if getattr(args, "env", False):
            try:
                agg["env"] = env_consistency(agg.get("geo") or {}, proxy=proxy)
            except Exception:
                agg["env"] = {}
        if getattr(args, "regions", False):
            try:
                agg["regions"] = compute_regions(agg.get("geo") or {})
            except Exception:
                agg["regions"] = None
        probe_d = None
        if getattr(args, "probe", False):
            probe_d = _probe_data(proxy, ip, None, args.timeout)
            agg["probe"] = probe_d
        if do_redact:
            agg = redact_agg(agg)
            probe_d = agg.get("probe")
        return ip, agg, probe_d

    set_http_options(strict_tls=strict, proxy=proxy if not gw else None)
    ordered_results = []
    try:
        if workers > 1 and len(targets) > 1 and not getattr(args, "interval", 0):
            with cf.ThreadPoolExecutor(max_workers=min(workers, len(targets))) as ex:
                fut_map = {ex.submit(_run_one, t): i for i, t in enumerate(targets)}
                buf = {}
                for fut in cf.as_completed(fut_map):
                    i = fut_map[fut]
                    try:
                        buf[i] = fut.result()
                    except Exception as e:  # noqa: BLE001
                        print("查询失败(%s): %s" % (targets[i][0], redact_secrets(str(e))), file=sys.stderr)
                        rc = 2
                for i in range(len(targets)):
                    if i in buf:
                        ordered_results.append(buf[i])
        else:
            for idx, item in enumerate(targets):
                if idx > 0 and getattr(args, "interval", 0):
                    time.sleep(args.interval)
                try:
                    ordered_results.append(_run_one(item))
                except Exception as e:  # noqa: BLE001
                    if gw:
                        print("网关查询失败(%s): %s" % (sanitize_proxy(gw), redact_secrets(str(e))), file=sys.stderr)
                    else:
                        print("查询失败(%s): %s" % (item[0], redact_secrets(str(e))), file=sys.stderr)
                    rc = 2
    finally:
        set_http_options(strict_tls=False, proxy="")

    aggs = []
    csv_rows = []
    for idx, (raw_ip, agg, probe_d) in enumerate(ordered_results):
        aggs.append(agg)
        csv_rows.append(_agg_to_row(agg))
        if args.json:
            print(render_json(agg))
        elif getattr(args, "brief", False):
            print(render_brief(agg))
        else:
            if idx:
                print()
            print(render_report(agg, color=color))
            if agg.get("env"):
                print(render_env(agg["env"]))
            if not getattr(args, "no_platforms", False):
                extra = render_platforms(agg)
                if extra:
                    print(extra)
            if agg.get("regions"):
                print(render_regions(agg["regions"]))
            if probe_d:
                print()
                _render_probe(probe_d)
        if getattr(args, "open", False):
            import webbrowser
            for u in ("https://www.abuseipdb.com/check/%s" % raw_ip,
                      "https://iphub.info/?ip=%s" % raw_ip):
                try:
                    webbrowser.open(u)
                except Exception:
                    pass
            print("已打开 abuseipdb / iphub 网页（IP 已带入，可人工核验）")

    if getattr(args, "csv", None):
        try:
            write_csv(csv_rows, args.csv)
            print("已导出 CSV: %s（%d 行）" % (args.csv, len(csv_rows)), file=sys.stderr)
        except Exception as e:  # noqa: BLE001
            print("导出 CSV 失败: %s" % e, file=sys.stderr)
            rc = 2
    if getattr(args, "md", None) and aggs:
        try:
            _export.write_markdown(aggs, args.md)
            print("已导出 Markdown: %s" % args.md, file=sys.stderr)
        except Exception as e:  # noqa: BLE001
            print("导出 Markdown 失败: %s" % e, file=sys.stderr)
            rc = 2
    if getattr(args, "html", None) and aggs:
        try:
            _export.write_html(aggs, args.html)
            print("已导出 HTML: %s" % args.html, file=sys.stderr)
        except Exception as e:  # noqa: BLE001
            print("导出 HTML 失败: %s" % e, file=sys.stderr)
            rc = 2
    return rc


def cmd_watch(args):
    """轮询监控：目标 IP 关键属性变化，或监控自身出口 IP 漂移。"""
    color = not args.no_color and sys.stdout.isatty()
    c = C(color)
    light = args.only or ["ipinfo", "ipapi", "proxycheck", "spamhaus"]

    def snap(agg):
        fl, vd, sc = agg["flags"], agg["verdict"], agg["scores"]
        return {
            "ip_type": agg.get("ip_type"),
            "proxy": fl.get("proxy"), "vpn": fl.get("vpn"),
            "hosting": fl.get("hosting"),
            "risk": vd.get("risk_score"),
            "spamhaus": sc.get("spamhaus_listed"),
        }

    def diff(old, new):
        ch = []
        for k in ("ip_type", "proxy", "vpn", "hosting", "risk", "spamhaus"):
            if old.get(k) != new.get(k):
                ch.append("%s: %s -> %s" % (k, old.get(k), new.get(k)))
        return ch

    print(c.b("监控开始：间隔 %ds，%s（Ctrl+C 停止）" %
              (args.interval, "出口 IP 漂移" if args.egress else "目标 IP 变化")))
    prev = {}
    prev_egress = None
    rounds = args.rounds or 10**9
    try:
        for r in range(rounds):
            ts = time.strftime("%Y-%m-%d %H:%M:%S")
            if args.egress:
                ip, via = get_egress_ip(args.timeout)
                if not ip:
                    print("[%s] 采样失败" % ts)
                elif prev_egress is None:
                    prev_egress = ip
                    print("[%s] 出口 IP: %s" % (ts, ip))
                elif ip != prev_egress:
                    print(c.yellow("[%s] ⚠️ 出口 IP 漂移: %s -> %s" % (ts, prev_egress, ip)))
                    prev_egress = ip
                else:
                    print(c.dim("[%s] 出口 IP 稳定: %s" % (ts, ip)))
            else:
                for ip in args.ips:
                    try:
                        ipaddress.ip_address(ip)
                    except ValueError:
                        continue
                    agg = check_ip(ip, only=light, timeout=args.timeout, refresh=True)
                    cur = snap(agg)
                    if ip in prev:
                        ch = diff(prev[ip], cur)
                        if ch:
                            print(c.yellow("[%s] ⚠️ %s 变化: %s" % (ts, ip, "; ".join(ch))))
                        else:
                            print(c.dim("[%s] %s 无变化 (risk=%s)" % (ts, ip, cur.get("risk"))))
                    else:
                        print("[%s] %s 基线: type=%s risk=%s" % (ts, ip, cur.get("ip_type"), cur.get("risk")))
                    prev[ip] = cur
            if r < rounds - 1:
                time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n监控已停止")
    return 0


_PROBE_SCEN = {
    "general": None,
    "browse": ["google", "x", "tiktok"],
    "ai": ["openai", "anthropic", "chatgpt"],
    "stream": ["netflix"],
    "account": ["google", "x"],
    "call": ["google"],
}


def _probe_data(proxy, expect_ip, only, timeout):
    if proxy:
        check_proxy_scheme(proxy)
    egress = _probe.egress_via(proxy, timeout) if proxy else get_egress_ip(timeout)[0]
    guard = None
    if expect_ip and egress and expect_ip != egress:
        guard = "出口(%s) ≠ 目标(%s)，实测结论只归因于 %s" % (egress, expect_ip, egress)
    rows = _probe.run_probe(proxy=proxy, only=only, timeout=timeout)
    return {"mode": "proxy" if proxy else "direct",
            "node": sanitize_proxy(proxy) if proxy else "direct",
            "egress": egress, "guard": guard, "targets": rows}


def _render_probe(d):
    tag = " [已脱敏]" if d.get("redacted") else ""
    print("实测出口 IP: %s（%s）%s" % (d.get("egress") or "未知",
                                   "经代理" if d.get("mode") == "proxy" else "本机直连", tag))
    if d.get("guard"):
        print("⚠️ " + d["guard"])
    if d.get("mode") == "proxy":
        print("⚠️ 出口匹配是必要条件，非充分条件：代理可能按域名/IPv6 分流，无法验证目标侧出口时按实际出口保守归因。")
    print("站点              状态                            详情")
    for r in d.get("targets", []):
        print("  %-12s %-28s %s" % (r["site"], r["verdict"], r["detail"]))
    print("说明: 200≠功能可用；403≠封号；401 可能只是没带 key；仅网页/公开 API 端点，未验证 App 功能；"
          "请求耗时含代理与 TLS，非线路 ping/丢包。未登录/未付费，仅只读探测。")


def cmd_probe(args):
    only = [x.strip() for x in args.only.split(",") if x.strip()] if args.only else None
    try:
        d = _probe_data(args.proxy, args.expect_ip, only, args.timeout)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 2
    if getattr(args, "redact", False):
        d = redact_probe_data(d)
    if getattr(args, "json", False):
        print(json.dumps(d, ensure_ascii=False, indent=2))
    else:
        _render_probe(d)
    return 0


def cmd_node(args):
    """面向用途的节点体检：出口一致性/短时稳定性 + 场景目标实测 + 与证据匹配的建议。"""
    proxy = args.proxy or os.environ.get("IPCHECK_PROXY", "").strip() or None
    if proxy:
        try:
            check_proxy_scheme(proxy)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
    safe_node = sanitize_proxy(proxy) if proxy else "direct"
    scen = args.scenario or "general"
    only = _PROBE_SCEN.get(scen)
    samples = max(1, args.samples)
    egress_list = []
    for i in range(samples):
        e = _probe.egress_via(proxy, args.timeout) if proxy else get_egress_ip(args.timeout)[0]
        egress_list.append(e)
        if i < samples - 1:
            time.sleep(args.interval)
    uniq = sorted({x for x in egress_list if x})
    stable = bool(egress_list) and all(egress_list) and len(uniq) == 1
    egress = egress_list[0] if egress_list else None
    guard = None
    if args.expect_ip and egress and egress != args.expect_ip:
        guard = "出口(%s) ≠ 目标(%s)" % (egress, args.expect_ip)
    rows = _probe.run_probe(proxy=proxy, only=only, timeout=args.timeout)

    bad_region = [r for r in rows if "地区限制" in r["verdict"]]
    challenge = [r for r in rows if "人机" in r["verdict"]]
    fail = [r for r in rows if "连接失败" in r["verdict"]]
    advice = []
    if not stable:
        advice.append("出口在短时采样中变化（%s）：长期账号/支付前应先解决出口稳定性。" % (",".join(uniq) or "未知"))
    if bad_region:
        advice.append("端点报告地区限制（%s）：当前出口不适合该端点。" % ",".join(r["site"] for r in bad_region))
    if challenge:
        advice.append("遇到人机验证（≠封号，%s）：可换出口或降低频率。" % ",".join(r["site"] for r in challenge))
    if fail and not bad_region:
        advice.append("部分目标连接失败（%s）：检查节点连通性。" % ",".join(r["site"] for r in fail))
    if not advice:
        advice.append("已测目标可达（未验证登录/业务功能）；短时结果不代表长期稳定。")

    data = {"scenario": scen, "mode": "proxy" if proxy else "direct",
            "node": safe_node, "egress": egress,
            "egress_samples": egress_list, "stable": stable, "guard": guard,
            "targets": rows, "advice": advice}
    if getattr(args, "save", False):
        _save_history({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "version": VERSION,
                       "node": safe_node, "scenario": scen, "mode": data["mode"],
                       "egress": egress, "stable": stable,
                       "targets": [{"site": r["site"], "verdict": r["verdict"]} for r in rows],
                       "advice": advice})
    if getattr(args, "redact", False):
        data = redact_probe_data(data)
        egress = data["egress"]
        uniq = sorted({x for x in data["egress_samples"] if x})
        guard = data["guard"]
    if getattr(args, "json", False):
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    print("节点体检（场景：%s）" % scen)
    print("出口: %s（%s，%d 次采样 %s）" % (
        egress or "未知", "经代理" if proxy else "本机直连", samples,
        "稳定" if stable else "有变化: " + (",".join(uniq) or "未知")))
    if guard:
        print("⚠️ %s —— 实测只归因于实际出口" % guard)
    if proxy:
        print("⚠️ 出口回显匹配是必要条件，非充分条件：同一代理可能按域名/IPv6 分流到不同出口，"
              "无法验证目标侧出口时，实测结论按实际出口保守归因。")
    print("场景目标:")
    for r in rows:
        print("  %-12s %-28s %s" % (r["site"], r["verdict"], r["detail"]))
    print("建议:")
    for a in advice:
        print("  - " + a)
    print("说明: 短时实测，不等于长期表现；仅网页/公开 API 端点，未验证 App 功能；请求耗时非线路 ping/丢包；不预测封号/账号安全。")
    return 0


def cmd_health(args):
    """逐源健康检查：探测每个源是否可用及延迟（上游失效/限流的显式降级）。"""
    ip = args.ip or "8.8.8.8"
    names = [n for n in (args.only or _sources.ALL_SOURCES) if n in _sources.SOURCES]
    strict = bool(getattr(args, "strict_tls", False))
    set_http_options(strict_tls=strict)

    def one(n):
        t0 = time.time()
        try:
            _sources.SOURCES[n](ip, args.timeout)
            return (n, True, int((time.time() - t0) * 1000), "")
        except Exception as e:  # noqa: BLE001
            return (n, False, int((time.time() - t0) * 1000), redact_secrets(str(e))[:90])

    rows = {}
    try:
        with cf.ThreadPoolExecutor(max_workers=min(len(names), 10) or 1) as ex:
            for r in ex.map(one, names):
                rows[r[0]] = r
    finally:
        set_http_options(strict_tls=False)
    print("源健康检查 (探针 IP=%s, 超时=%.0fs)" % (ip, args.timeout))
    print("  %-18s %-6s %-7s %s" % ("源", "状态", "耗时", "错误"))
    okn = 0
    for n in names:
        _, ok, ms, err = rows[n]
        okn += 1 if ok else 0
        print("  %-18s %-6s %-7s %s" % (n, "OK" if ok else "FAIL", "%dms" % ms, err))
    print("正常 %d/%d（FAIL 的源在检测中会自动跳过并标注，不会影响其它源）" % (okn, len(names)))
    return 0


def _measure_node(proxy, scenario, samples, interval, timeout):
    if proxy:
        check_proxy_scheme(proxy)
    safe_node = sanitize_proxy(proxy) if proxy else "direct"
    only = _PROBE_SCEN.get(scenario)
    egress_list = []
    for i in range(max(1, samples)):
        e = _probe.egress_via(proxy, timeout) if proxy else get_egress_ip(timeout)[0]
        egress_list.append(e)
        if i < samples - 1:
            time.sleep(interval)
    uniq = sorted({x for x in egress_list if x})
    stable = bool(egress_list) and all(egress_list) and len(uniq) == 1
    rows = _probe.run_probe(proxy=proxy, only=only, timeout=timeout)
    region = sum(1 for r in rows if "地区限制" in r["verdict"])
    challenge = sum(1 for r in rows if "人机" in r["verdict"])
    fail = sum(1 for r in rows if "连接失败" in r["verdict"])
    tls = [r["layers"]["tls_ms"] for r in rows if r.get("layers") and r["layers"].get("tls_ms") is not None]
    avg_tls = round(sum(tls) / len(tls)) if tls else None
    lat = [r["elapsed_ms"] for r in rows if r.get("elapsed_ms") is not None and r.get("status") is not None]
    avg_lat = round(sum(lat) / len(lat)) if lat else avg_tls
    return {"node": safe_node, "egress": egress_list[0] if egress_list else None,
            "stable": stable, "region": region, "challenge": challenge, "fail": fail,
            "avg_tls_ms": avg_tls, "avg_latency_ms": avg_lat, "targets": rows}


def _recommend_nodes(nodes):
    """按用途筛：先排除地区限制/连接失败，再偏好稳定、少挑战、低延迟（兼容直连与代理耗时）。"""
    ok = [n for n in nodes if n.get("region", 0) == 0 and n.get("fail", 0) == 0]
    if not ok:
        return None

    def _lat(n):
        v = n.get("avg_latency_ms")
        if v is None:
            v = n.get("avg_tls_ms")
        return v if v is not None else 10 ** 9

    ok.sort(key=lambda n: (0 if n.get("stable") else 1, n.get("challenge", 0), _lat(n)))
    return ok[0]["node"]


def cmd_compare(args):
    spec = [x.strip() for x in args.nodes.split(",") if x.strip()]
    if not spec:
        print("请用 --nodes 给出节点，如 --nodes 'http://p1,http://p2'", file=sys.stderr)
        return 2
    measured = []
    for nd in spec:
        proxy = None if nd.lower() in ("direct", "本机", "") else nd
        try:
            measured.append(_measure_node(proxy, args.scenario, args.samples, args.interval, args.timeout))
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
    best = _recommend_nodes(measured)
    data = {"scenario": args.scenario, "nodes": measured, "best": best}
    if getattr(args, "redact", False):
        data = redact_probe_data(data)
        measured = data["nodes"]
        best = data["best"]
    if getattr(args, "json", False):
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    print("节点对比（场景：%s）" % args.scenario)
    print("  %-24s %-16s %-6s %-6s %-6s %-6s %-9s %s" % (
        "节点", "出口", "稳定", "地区", "挑战", "失败", "平均耗时", "结论"))
    for n in measured:
        if n["node"] == best:
            concl = "✅ 推荐"
        elif n["region"]:
            concl = "⛔ 地区限制"
        elif n["fail"]:
            concl = "⚠️ 连接失败"
        else:
            concl = "备选"
        ms = n.get("avg_latency_ms") if n.get("avg_latency_ms") is not None else n.get("avg_tls_ms")
        ms_s = ("%dms" % ms) if ms is not None else "-"
        print("  %-24s %-16s %-6s %-6s %-6s %-6s %-9s %s" % (
            n["node"][:24], (n["egress"] or "?")[:16], "是" if n["stable"] else "否",
            n["region"], n["challenge"], n["fail"], ms_s, concl))
    print("推荐: " + (best if best else "无（均存在地区限制/连接失败）"))
    print("说明: 同场景/同时间/同次数的短时对比；请求耗时含代理/TLS，非线路 ping/丢包；不代表长期稳定性，也不预测封号。")
    return 0


def _history_path():
    p = os.environ.get("IPCHECK_HISTORY", "").strip()
    return p or os.path.join(os.path.expanduser("~"), ".ipcheck_history.jsonl")


def _save_history(entry):
    clean = dict(entry)
    if clean.get("node"):
        clean["node"] = sanitize_proxy(clean["node"])
    try:
        write_private_file(_history_path(), json.dumps(clean, ensure_ascii=False) + "\n", append=True)
    except Exception:
        pass


def _load_history():
    p = _history_path()
    out = []
    try:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        ent = json.loads(line)
                        if isinstance(ent, dict) and ent.get("node"):
                            ent["node"] = sanitize_proxy(ent["node"])
                        out.append(ent)
                    except Exception:
                        continue
    except FileNotFoundError:
        pass
    return out


def _diff_runs(prev, cur):
    """比较两次复测：区分 算法版本变化 / 出口变化 / 目标表现变化。"""
    ch = []
    if prev.get("version") != cur.get("version"):
        ch.append("算法版本 %s → %s（评分/逻辑可能变化，不代表 IP 本身变化）"
                  % (prev.get("version"), cur.get("version")))
    if prev.get("egress") != cur.get("egress"):
        ch.append("出口 %s → %s（节点可能换了出口）" % (prev.get("egress"), cur.get("egress")))
    pt = {t.get("site"): t.get("verdict") for t in prev.get("targets", [])}
    ct = {t.get("site"): t.get("verdict") for t in cur.get("targets", [])}
    for s in sorted(set(pt) | set(ct)):
        if pt.get(s) != ct.get(s):
            ch.append("%s: %s → %s（目标表现变化）" % (s, pt.get(s), ct.get(s)))
    return ch or ["无显著变化"]


def cmd_history(args):
    entries = _load_history()
    if args.node:
        want = sanitize_proxy(args.node)
        entries = [e for e in entries if e.get("node") in (args.node, want)]
    if args.scenario:
        entries = [e for e in entries if e.get("scenario") == args.scenario]
    last = entries[-max(1, args.last):]
    if getattr(args, "json", False):
        print(json.dumps(last, ensure_ascii=False, indent=2))
        return 0
    if not last:
        print("无历史记录（用 `node --save` 存档）")
        return 0
    print("历史复测（最近 %d 条）:" % len(last))
    for e in last:
        print("  %s  v%s  节点=%s  出口=%s  场景=%s  稳定=%s" % (
            e.get("ts"), e.get("version"), e.get("node"), e.get("egress"), e.get("scenario"), e.get("stable")))
    if len(last) >= 2:
        print("最近两次差异:")
        for line in _diff_runs(last[-2], last[-1]):
            print("  - " + line)
    return 0


def cmd_cache(args):
    """查看/清理本地来源缓存（防止长期留存本地查询 IP 痕迹）。"""
    if args.clear:
        n = _cache.clear_cache()
        if args.json:
            print(json.dumps({"action": "clear", "removed": n, "path": _cache.cache_path()}, ensure_ascii=False, indent=2))
        else:
            print("已清空本地缓存（移除 %d 条，路径 %s）" % (n, _cache.cache_path()))
        return 0
    if args.prune:
        n = _cache.prune_expired()
        if args.json:
            print(json.dumps({"action": "prune", "removed": n, "stats": _cache.cache_stats()}, ensure_ascii=False, indent=2))
        else:
            print("已清理过期/损坏缓存条目 %d 条" % n)
        return 0
    st = _cache.cache_stats()
    if args.json:
        print(json.dumps(st, ensure_ascii=False, indent=2))
    else:
        print("本地缓存状态:")
        print("  路径   : %s (%s)" % (st["path"], "存在" if st["exists"] else "不存在"))
        print("  大小   : %d bytes%s" % (st["size_bytes"], ("  权限:" + st["mode"]) if st["mode"] else ""))
        print("  条目   : 总计 %d（有效 %d / 过期 %d / 异常 %d）" % (
            st["total"], st["valid"], st["expired"], st["invalid"]))
        print("  私有目录: %s" % private_cache_dir())
    return 0


def cmd_doctor(args):
    """环境与隐私安全自检（绝不打印任何 API Key 或代理密码明文）。"""
    env_keys = {k: bool(os.environ.get(k, "").strip()) for k in SENSITIVE_ENV_VARS}
    proxy_raw = os.environ.get("IPCHECK_PROXY", "").strip()
    gw_raw = os.environ.get("IPCHECK_GATEWAY", "").strip()
    opt_deps = {}
    for mod in ("maxminddb", "playwright"):
        try:
            __import__(mod)
            opt_deps[mod] = True
        except Exception:
            opt_deps[mod] = False
    mmdb = _sources._maxmind_path()
    cstats = _cache.cache_stats()
    hpath = _history_path()
    h_exists = os.path.exists(hpath)
    h_mode = None
    if h_exists and os.name != "nt":
        try:
            h_mode = oct(os.stat(hpath).st_mode & 0o777)
        except OSError:
            pass
    warnings = []
    if gw_raw and gw_raw.lower().startswith("http://") and not is_loopback_url(gw_raw) and env_keys.get("IPCHECK_GATEWAY_TOKEN"):
        warnings.append("IPCHECK_GATEWAY 为非本机明文 HTTP 且已配置令牌，建议改用 HTTPS")
    if proxy_raw:
        try:
            check_proxy_scheme(proxy_raw)
        except ValueError as e:
            warnings.append(str(e))
    if cstats.get("mode") and cstats["mode"] not in ("0o600", "0o400"):
        warnings.append("缓存文件权限较宽(%s)，建议 chmod 600 %s" % (cstats["mode"], cstats["path"]))
    if h_mode and h_mode not in ("0o600", "0o400"):
        warnings.append("历史文件权限较宽(%s)，建议 chmod 600 %s" % (h_mode, hpath))

    info = {
        "version": VERSION,
        "python": sys.version.split()[0],
        "sources_count": len(_sources.ALL_SOURCES),
        "strict_tls_env": is_strict_tls(),
        "proxy": sanitize_proxy(proxy_raw) if proxy_raw else None,
        "gateway": sanitize_proxy(gw_raw) if gw_raw else None,
        "keys_configured": env_keys,
        "optional_deps": opt_deps,
        "maxmind_db": bool(mmdb),
        "cache": cstats,
        "history": {"path": hpath, "exists": h_exists, "mode": h_mode},
        "private_cache_dir": private_cache_dir(),
        "warnings": warnings,
    }
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0
    print("ipcheck doctor (v%s / Python %s)" % (info["version"], info["python"]))
    print("  数据源数   : %d" % info["sources_count"])
    print("  严格 TLS   : %s" % ("开启" if info["strict_tls_env"] else "默认(可用 --strict-tls 开启)"))
    print("  代理配置   : %s" % (info["proxy"] or "未配置"))
    print("  网关配置   : %s" % (info["gateway"] or "未配置"))
    set_keys = [k for k, v in env_keys.items() if v]
    print("  已配密钥   : %s（仅显示变量名，绝不输出明文）" % (", ".join(set_keys) if set_keys else "无（免 key 模式）"))
    print("  可选依赖   : maxminddb=%s  playwright=%s  MaxMind库=%s" % (
        "有" if opt_deps["maxminddb"] else "无",
        "有" if opt_deps["playwright"] else "无",
        "已就绪" if mmdb else "未配置"))
    print("  缓存文件   : %s（%d 条%s）" % (
        cstats["path"], cstats["total"], (", 权限 " + cstats["mode"]) if cstats["mode"] else ""))
    print("  历史文件   : %s（%s%s）" % (
        hpath, "存在" if h_exists else "未创建", (", 权限 " + h_mode) if h_mode else ""))
    print("  私有目录   : %s" % info["private_cache_dir"])
    if warnings:
        print("  ⚠️ 提醒:")
        for w in warnings:
            print("    - " + w)
    else:
        print("  ✅ 环境与隐私配置正常")
    return 0


def cmd_web(args):
    """启动零依赖本机 Web 控制台（默认仅绑定 127.0.0.1）。"""
    return _webui.serve_webui(host=args.host, port=args.port, timeout=args.timeout, open_browser=args.open)


def build_parser():
    p = argparse.ArgumentParser(
        prog="ipcheck",
        description="多源 IP 信誉检测（18 源聚合 / 证据分级 / 隐私加固 / 可选实测）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  ipcheck 8.8.8.8\n"
               "  ipcheck 8.8.8.8 --brief --redact\n"
               "  ipcheck 8.8.8.8 --strict-tls --no-cache\n"
               "  ipcheck example.com --resolve --html report.html\n"
               "  ipcheck myip --redact\n"
               "  ipcheck doctor\n"
               "  ipcheck cache --clear\n")
    p.add_argument("--version", action="version", version="ipcheck " + VERSION)
    sub = p.add_subparsers(dest="cmd")

    pc = sub.add_parser("check", help="检测一个或多个 IP（支持 CIDR 网段、stdin `-` 与域名解析）")
    pc.add_argument("ips", nargs="*", help="要检测的 IP / CIDR / `-`(从标准输入提取)；加 --resolve 支持域名/URL")
    pc.add_argument("--file", default=None, help="从文件读 IP（每行一个，# 注释）")
    pc.add_argument("--resolve", action="store_true", help="允许传入域名或 URL，自动 DNS 解析后检测")
    pc.add_argument("--workers", type=int, default=1, help="批量并发数（1–16，配合 --file 加速，注意速率限制）")
    pc.add_argument("--csv", default=None, help="把结果导出 CSV")
    pc.add_argument("--md", default=None, help="把结果导出 Markdown 报告")
    pc.add_argument("--html", default=None, help="把结果导出单文件 HTML 报告")
    pc.add_argument("--only", type=_parse_only, default=None,
                    help="只用这些源，逗号分隔: " + ",".join(_sources.ALL_SOURCES))
    pc.add_argument("--json", action="store_true", help="输出 JSON")
    pc.add_argument("--brief", action="store_true", help="一行式简报")
    pc.add_argument("--open", action="store_true", help="检测后自动打开 abuseipdb/iphub 网页(IP已带入)")
    pc.add_argument("--env", action="store_true", help="附加环境一致性检测（本机时区/DNS vs IP，防关联指纹）")
    pc.add_argument("--platforms", action="store_true", help="(兼容保留) 站点适配度现已默认显示")
    pc.add_argument("--no-platforms", action="store_true", help="不显示站点适配度")
    pc.add_argument("--regions", action="store_true", help="追加各服务在 IP 所在国的可用性(OpenAI/Netflix/PayPal 等)")
    pc.add_argument("--probe", action="store_true", help="追加实测：从出口(或 --proxy)真实访问各站点(只读)")
    pc.add_argument("--proxy", default=None, help="经此代理发起查询/实测，支持 http:// / https:// / socks5:// / socks5h://")
    pc.add_argument("--gateway", default=None,
                    help="走自建网关（也可用环境变量 IPCHECK_GATEWAY），客户端无需任何源 key")
    pc.add_argument("--interval", type=float, default=0.0,
                    help="批量时每个 IP 之间的间隔秒（防免费源限流）")
    pc.add_argument("--refresh", action="store_true", help="忽略来源缓存，强制重新查询")
    pc.add_argument("--no-cache", action="store_true", help="无痕模式：本次不读也不写本地缓存文件")
    pc.add_argument("--strict-tls", action="store_true", help="严格 TLS：禁用明文 HTTP 源与本机明文 UDP DNS")
    pc.add_argument("--redact", action="store_true", help="脱敏输出：打码目标 IP/主机名/本地 DNS IP，便于安全分享")
    pc.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    pc.add_argument("--no-color", action="store_true")
    pc.set_defaults(func=cmd_check)

    po = sub.add_parser("open", help="打开网页并自动填入 IP（人工核验用）")
    po.add_argument("ip")
    po.add_argument("--all", action="store_true", help="打开全部站点")
    po.add_argument("--which", default=None,
                    help="指定站点，逗号分隔: abuseipdb,iphub,scamalytics,stopforumspam")
    po.set_defaults(func=cmd_open)

    pm = sub.add_parser("myip", help="查看当前出口 IP（HTTPS 优先）")
    pm.add_argument("--proxy", default=None, help="经此 HTTP 代理查看出口")
    pm.add_argument("--strict-tls", action="store_true", help="严格 TLS（禁用明文 HTTP 回退）")
    pm.add_argument("--redact", action="store_true", help="打码出口 IP 与 DNS IP")
    pm.add_argument("--json", action="store_true")
    pm.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    pm.add_argument("--no-color", action="store_true")
    pm.set_defaults(func=cmd_myip)

    ps = sub.add_parser("stability", help="出口 IP 稳定性检测")
    ps.add_argument("--rounds", type=int, default=3, help="采样轮数（非交互）")
    ps.add_argument("--interval", type=int, default=5, help="采样间隔秒（非交互）")
    ps.add_argument("--interactive", action="store_true", help="断开/重连前后对比")
    ps.add_argument("--only", type=_parse_only, default=None, help="完整检测时使用的源")
    ps.add_argument("--json", action="store_true")
    ps.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    ps.add_argument("--no-color", action="store_true")
    ps.set_defaults(func=cmd_stability)

    pw = sub.add_parser("watch", help="轮询监控：目标 IP 变化 / 出口 IP 漂移")
    pw.add_argument("ips", nargs="*", help="要监控的 IP（--egress 时不需要）")
    pw.add_argument("--egress", action="store_true", help="监控自身出口 IP 是否漂移")
    pw.add_argument("--interval", type=int, default=60, help="轮询间隔秒")
    pw.add_argument("--rounds", type=int, default=0, help="轮询轮数，0=直到 Ctrl+C")
    pw.add_argument("--only", type=_parse_only, default=None, help="监控使用的源（默认轻量集）")
    pw.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    pw.add_argument("--no-color", action="store_true")
    pw.set_defaults(func=cmd_watch)

    pp = sub.add_parser("probe", help="实测：从出口/代理只读访问各站点，给出分层可用性状态")
    pp.add_argument("--proxy", default=None, help="经此 HTTP 代理出口，如 http://host:port")
    pp.add_argument("--expect-ip", default=None, help="期望出口 IP；若实际出口不符会告警")
    pp.add_argument("--only", default=None, help="只测这些站点，逗号分隔: " + ",".join(_probe.TARGETS))
    pp.add_argument("--redact", action="store_true", help="打码出口 IP")
    pp.add_argument("--timeout", type=float, default=10)
    pp.add_argument("--no-color", action="store_true")
    pp.add_argument("--json", action="store_true", help="输出结构化 JSON（不混排版文本）")
    pp.set_defaults(func=cmd_probe)

    pn = sub.add_parser("node", help="面向用途的节点体检：出口一致性/稳定性 + 场景目标实测 + 建议")
    pn.add_argument("--proxy", default=None, help="经此 HTTP 代理出口，如 http://host:port")
    pn.add_argument("--expect-ip", default=None, help="期望出口 IP；不符会告警")
    pn.add_argument("--scenario", default="general",
                    choices=list(_PROBE_SCEN), help="用途场景")
    pn.add_argument("--samples", type=int, default=3, help="出口采样次数")
    pn.add_argument("--interval", type=int, default=2, help="采样间隔秒")
    pn.add_argument("--redact", action="store_true", help="打码出口 IP")
    pn.add_argument("--timeout", type=float, default=10)
    pn.add_argument("--json", action="store_true")
    pn.add_argument("--save", action="store_true", help="把本次结果存入本地历史（代理凭据已自动脱敏）")
    pn.set_defaults(func=cmd_node)

    pcmp = sub.add_parser("compare", help="多节点同条件对比（出口稳定/地区/挑战/延迟），给出推荐")
    pcmp.add_argument("--nodes", required=True, help="节点逗号分隔：http://p1,http://p2 或 direct")
    pcmp.add_argument("--scenario", default="general", choices=list(_PROBE_SCEN))
    pcmp.add_argument("--samples", type=int, default=2)
    pcmp.add_argument("--interval", type=int, default=2)
    pcmp.add_argument("--redact", action="store_true", help="打码出口 IP")
    pcmp.add_argument("--timeout", type=float, default=10)
    pcmp.add_argument("--json", action="store_true")
    pcmp.set_defaults(func=cmd_compare)

    ph = sub.add_parser("history", help="历史复测：查看存档并对比(节点变/算法变/目标变)")
    ph.add_argument("--node", default=None, help="只看某节点(代理或 direct)")
    ph.add_argument("--scenario", default=None, help="只看某场景")
    ph.add_argument("--last", type=int, default=5, help="看最近 N 条")
    ph.add_argument("--json", action="store_true")
    ph.set_defaults(func=cmd_history)

    phl = sub.add_parser("health", help="源健康检查：逐源探测可用性/延迟（上游失效显式降级）")
    phl.add_argument("--ip", default="8.8.8.8", help="探针 IP")
    phl.add_argument("--only", type=_parse_only, default=None, help="只检查这些源")
    phl.add_argument("--strict-tls", action="store_true", help="严格 TLS 模式测试")
    phl.add_argument("--timeout", type=float, default=8)
    phl.set_defaults(func=cmd_health)

    pca = sub.add_parser("cache", help="查看/清理本地来源缓存")
    pca.add_argument("--prune", action="store_true", help="仅清理过期与损坏条目")
    pca.add_argument("--clear", action="store_true", help="清空全部缓存并删除缓存文件")
    pca.add_argument("--json", action="store_true")
    pca.set_defaults(func=cmd_cache)

    pd = sub.add_parser("doctor", help="环境与隐私安全自检（不打印任何密钥明文）")
    pd.add_argument("--json", action="store_true")
    pd.set_defaults(func=cmd_doctor)

    pwu = sub.add_parser("web", help="启动零依赖本机 Web 仪表盘（默认 127.0.0.1:8788）")
    pwu.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1，不建议暴露公网）")
    pwu.add_argument("--port", type=int, default=8788, help="监听端口")
    pwu.add_argument("--open", action="store_true", help="启动后自动打开浏览器")
    pwu.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    pwu.set_defaults(func=cmd_web)
    return p


_SUBCOMMANDS = (
    "check", "myip", "stability", "open", "watch", "probe", "node",
    "compare", "history", "health", "cache", "doctor", "web",
    "-h", "--help", "--version", "-V",
)


def main(argv=None):
    _setup_console()
    argv = argv if argv is not None else sys.argv[1:]
    if argv and argv[0] not in _SUBCOMMANDS:
        argv = ["check"] + argv
    p = build_parser()
    if not argv:
        p.print_help()
        return 0
    args = p.parse_args(argv)
    if not getattr(args, "func", None):
        p.print_help()
        return 0
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n已中断", file=sys.stderr)
        return 130


__all__ = [
    "_setup_console", "_expand_cidr", "_extract_stdin_ips", "_resolve_target",
    "cmd_myip", "cmd_open", "cmd_stability", "_parse_only", "gateway_check",
    "cmd_check", "cmd_watch", "_probe_data", "_render_probe", "cmd_probe",
    "cmd_node", "cmd_health", "_measure_node", "_recommend_nodes",
    "cmd_compare", "_history_path", "_save_history", "_load_history",
    "_diff_runs", "cmd_history", "cmd_cache", "cmd_doctor", "cmd_web",
    "build_parser", "main",
]
