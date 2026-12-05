# -*- coding: utf-8 -*-
"""render.py — 终端报告、简报与 JSON 渲染。"""
import json

from ipcheck_lib.constants import SOURCE_LABEL


def render_platforms(agg):
    rows = agg.get("platforms") or []
    if not rows:
        return ""
    lines = ["站点适配度(规则推算,非实测; 红灯=机房/代理/VPN 易触发风控，不代表一定不可用或会封号):"]
    for r in rows:
        lines.append("  %s  %-18s %s" % (r["label"], r["platform"], r["note"]))
    return "\n".join(lines)


def render_regions(reg):
    lines = ["服务地区可用性(按 IP 所在国 %s，近似，以官方为准):" % (reg.get("country") or "?")]
    for s in reg.get("services", []):
        lines.append("  %s  %-16s %s" % (s["label"], s["service"], s["note"]))
    return "\n".join(lines)


def render_env(env):
    lines = []
    tz = env.get("tz_ok")
    if tz is None:
        tz_s = "无法判断"
    else:
        tz_s = "✅ 一致" if tz else "⚠️ 不一致"
    lines.append("环境一致性:")
    lines.append("  时区: 本机 UTC%+g  vs  IP≈UTC%s  %s" %
                 (env.get("local_utc", 0),
                  ("%+g" % env["ip_utc"]) if env.get("ip_utc") is not None else "?", tz_s))
    dns = env.get("dns") or {}
    if dns.get("geo"):
        lines.append("  DNS : 解析器 %s (%s)" % (dns.get("geo"), dns.get("ip")))
    elif dns.get("error"):
        lines.append("  DNS : 检测失败（%s）" % dns.get("error"))
    for n in env.get("notes", []):
        lines.append("  ⚠️ " + n)
    if not env.get("warn"):
        lines.append("  结论: ✅ 环境基本一致")
    else:
        lines.append("  结论: ⚠️ 环境不一致，易被平台风控识别")
    return "\n".join(lines)


class C:
    def __init__(self, enabled=True):
        self.on = enabled

    def _w(self, code, s):
        return ("\033[%sm%s\033[0m" % (code, s)) if self.on else str(s)

    def b(self, s):
        return self._w("1", s)

    def dim(self, s):
        return self._w("2", s)

    def green(self, s):
        return self._w("32", s)

    def yellow(self, s):
        return self._w("33", s)

    def orange(self, s):
        return self._w("38;5;208", s)

    def red(self, s):
        return self._w("31", s)

    def cyan(self, s):
        return self._w("36", s)


def _fmt_bool(v):
    if v is True:
        return "是"
    if v is False:
        return "否"
    return "未知"


def _color_level(c, level, s):
    return {"clean": c.green, "low": c.yellow, "medium": c.orange, "high": c.red}.get(level, str)(s)


def render_report(agg, color=True):
    c = C(color)
    geo, net, fl, sc, vd = agg["geo"], agg["network"], agg["flags"], agg["scores"], agg["verdict"]
    lines = []
    lines.append(c.b("=" * 60))
    title = "IP 信誉检测报告  " + c.cyan(agg["ip"])
    if agg.get("redacted"):
        title += c.dim("  [已脱敏]")
    if agg.get("resolved_from"):
        title += c.dim("  (解析自 %s)" % agg["resolved_from"])
    lines.append(c.b(title))
    lines.append(c.b("=" * 60))
    if agg.get("generated_at"):
        lines.append(c.dim("查询时间    : " + str(agg["generated_at"]) + "（各源响应时间见 JSON sources.query_time）"))

    loc = " ".join([x for x in [geo.get("country"), geo.get("region"), geo.get("city")] if x]) or "-"
    lines.append("位置        : " + loc + (("   时区 " + geo["timezone"]) if geo.get("timezone") else ""))
    lines.append("ASN / 组织  : " + (net.get("asn_org") or "-"))
    lines.append("ISP         : " + (net.get("isp") or "-"))
    if net.get("cloud"):
        lines.append("云厂商      : " + str(net["cloud"]) + "（云/托管网络推断，未独立验证该地址实际用途）")
    if net.get("hostname"):
        lines.append("PTR 主机名  : " + str(net["hostname"]))
    if net.get("type"):
        lines.append("网络类型    : " + str(net["type"]) + ((" / 用途:" + str(net["usage_type"])) if net.get("usage_type") else ""))
    lines.append("IP 类型     : " + (agg.get("ip_type") or "-"))
    oc = agg.get("origin_check") or {}
    if oc.get("status") and oc["status"] != "unknown":
        lines.append("归属一致    : " + str(oc.get("label") or "-"))
    reg = net.get("registry") or {}
    if reg.get("handle") or reg.get("org") or reg.get("name"):
        lines.append("登记(RDAP)  : %s / %s / %s" % (
            reg.get("handle") or "-", reg.get("range") or "-", reg.get("org") or reg.get("name") or "-"))
    rt = net.get("routing") or {}
    if rt.get("prefix") or rt.get("origin_asn") is not None:
        asns = rt.get("asns") or []
        if len(asns) > 1:
            origins = ", ".join("AS%s(%s)" % (a.get("asn") or "?", a.get("holder") or "-") for a in asns)
            lines.append("路由(BGP)   : %s announced=%s MOAS 多起源: %s" % (
                rt.get("prefix") or "-", rt.get("announced"), origins))
        else:
            lines.append("路由(BGP)   : %s announced=%s origin AS%s (%s)" % (
                rt.get("prefix") or "-", rt.get("announced"), rt.get("origin_asn") or "?",
                rt.get("origin_holder") or "-"))
    lines.append("-" * 60)
    lines.append("代理 Proxy  : " + _fmt_bool(fl.get("proxy")) +
                 "    VPN: " + _fmt_bool(fl.get("vpn")) +
                 "    托管 Hosting: " + _fmt_bool(fl.get("hosting")))
    lines.append("移动网络    : " + _fmt_bool(fl.get("mobile")) + "    Tor: " + _fmt_bool(fl.get("tor")))
    lines.append(c.dim("说明: 以上 代理/VPN/托管 为数据库/规则标签（'标记为VPN'≠'实际是VPN'），非实测。"))
    extra = []
    if fl.get("residential_proxy") is not None:
        extra.append("住宅代理: " + _fmt_bool(fl.get("residential_proxy")))
    if sc.get("iphub_block") is not None:
        extra.append("iphub block: %s（0=住宅 / 1=坏 / 2=混合）" % sc.get("iphub_block"))
    if extra:
        lines.append("附加信号    : " + "    ".join(extra))
    lines.append("-" * 60)
    fs = sc.get("fraud_score")
    fr = sc.get("fraud_risk")
    lines.append("欺诈分(Scamalytics): " + (("%d/100" % fs) if fs is not None else "—") +
                 (("  (%s Risk)" % fr) if fr else ""))
    ac = sc.get("abuse_confidence")
    ar = sc.get("abuse_reports")
    lines.append("滥用置信度(AbuseIPDB): " + (("%d%%" % ac) if ac is not None else "—（需 ABUSEIPDB_API_KEY）") +
                 (("  报告数:%s" % ar) if ar is not None else ""))
    free = []
    if sc.get("sfs_frequency") is not None:
        free.append("StopForumSpam频率:%s" % sc.get("sfs_frequency"))
    if sc.get("bl_attacks") is not None:
        free.append("blocklist.de攻击:%s" % sc.get("bl_attacks"))
    if sc.get("ipsum_listed") is not None:
        free.append("IPsum:" + ("命中(%s条)" % sc.get("ipsum_score") if sc.get("ipsum_listed") else "未命中"))
    lines.append("滥用举报(免key)      : " + ("  ".join(free) if free else "—"))
    auth = []
    if sc.get("spamhaus_malicious") is not None:
        z = sc.get("spamhaus_zones") or []
        if sc.get("spamhaus_malicious"):
            auth.append("Spamhaus:恶意名单命中" + (("(%s)" % "/".join(z)) if z else ""))
        elif sc.get("spamhaus_policy"):
            auth.append("Spamhaus:仅策略名单(PBL,发信策略,非恶意行为)")
        else:
            auth.append("Spamhaus:未命中")
    if sc.get("vt_malicious") is not None:
        auth.append("VirusTotal:恶意%s" % sc.get("vt_malicious"))
    if auth:
        lines.append("权威滥用源  : " + "  ".join(auth))
    lines.append("-" * 60)
    rs = vd.get("risk_score")
    verdict = ("%d/100  %s" % (rs, vd["label"])) if rs is not None else vd["label"]
    lines.append("规则提示分  : " + _color_level(c, vd["risk_level"], verdict) + c.dim("  (经验规则分,非概率)"))
    conf = agg.get("confidence") or {}

    def _cl(k):
        return {"high": "高", "medium": "中", "low": "低", "unknown": "未知"}.get(
            (conf.get(k) or {}).get("level"), "-")

    lines.append("置信度      : 地理:%s  代理:%s  VPN:%s  托管:%s  滥用:%s"
                 % (_cl("geo"), _cl("proxy"), _cl("vpn"), _cl("hosting"), _cl("abuse")))
    ev = []
    for label, key in (("代理", "proxy"), ("VPN", "vpn"), ("托管", "hosting"), ("地理", "geo")):
        cc = conf.get(key) or {}
        if not cc:
            continue
        if key == "geo":
            vtxt = str(cc.get("value")) if cc.get("value") else "未知"
        else:
            vtxt = "是" if cc.get("value") is True else ("否" if cc.get("value") is False else "未知")
        ev.append("  %-3s=%s 强度:%s 支持:%s 反对:%s" % (
            label, vtxt, _cl(key),
            ",".join(cc.get("support") or []) or "-",
            ",".join(cc.get("oppose") or []) or "-"))
    if ev:
        lines.append("证据强度    :")
        lines.extend(ev)
    evd = agg.get("evidence") or {}
    if evd:
        parts = []
        for k, cn in (("geo", "地理"), ("proxy", "代理"), ("vpn", "VPN"),
                      ("hosting", "托管"), ("tor", "Tor"), ("abuse", "滥用")):
            e = evd.get(k) or {}
            parts.append("%s[%s]" % (cn, ",".join(e.get("sources") or []) or "-"))
        lines.append("字段来源    : " + "  ".join(parts))
    for note in agg.get("conflicts", []):
        lines.append(c.dim("备注        : " + note))
    lines.append("-" * 60)
    pf = agg.get("platform_fit") or []
    if pf:
        lines.append("平台适配度(启发式,非平台真实判定):")
        for item in pf:
            lines.append("  %s  %s  %s" % (item["label"], item["category"], item["reason"]))
        lines.append("-" * 60)
    dec = agg.get("decisions") or []
    if dec:
        lines.append("使用建议(启发式,综合IP画像):")
        for d in dec:
            lines.append("  %s  %-14s %s" % (d["label"], d["use"], d["reason"]))
        lines.append("-" * 60)
    ok = [SOURCE_LABEL.get(r["source"], r["source"]) for r in agg["sources"] if r["ok"]]
    bad = [SOURCE_LABEL.get(r["source"], r["source"]) + "(" + (r["error"] or "失败") + ")"
           for r in agg["sources"] if not r["ok"]]
    lines.append("数据源 成功 : " + (", ".join(ok) if ok else "无"))
    if bad:
        lines.append("数据源 跳过 : " + ", ".join(bad))
    cs = {}
    for r in agg["sources"]:
        cs[r.get("cache_status")] = cs.get(r.get("cache_status"), 0) + 1
    if cs.get("valid") or cs.get("expired_refresh_failed") or cs.get("bypassed"):
        parts = []
        if cs.get("valid"):
            parts.append("%d 项来自有效缓存(时间见 JSON)" % cs["valid"])
        if cs.get("expired_refresh_failed"):
            parts.append("%d 项过期且刷新失败" % cs["expired_refresh_failed"])
        if cs.get("bypassed"):
            parts.append("无痕模式(--no-cache，未读写磁盘缓存)")
        lines.append("缓存        : " + "；".join(parts))
    stale = agg.get("stale_sources") or []
    if stale:
        def _d(sec):
            if sec is None:
                return "?"
            if sec >= 86400:
                return "%d天" % (sec // 86400)
            if sec >= 3600:
                return "%d小时" % (sec // 3600)
            return "%d分" % (sec // 60)
        lines.append("⚠️ 过期证据(参与判断): " + ", ".join(
            "%s(取于%s,已过期%s)" % (SOURCE_LABEL.get(s["source"], s["source"]),
                                   s.get("fetched_at") or "?", _d(s.get("stale_seconds")))
            for s in stale))
    lines.append(c.dim("ℹ️ 多源规则初筛，非概率、非实测；“干净/风险”仅表示证据倾向，不等于安全结论。"))
    lines.append(c.b("=" * 60))
    return "\n".join(lines)


def render_brief(agg):
    """一行式简报，便于快速扫读。"""
    geo, net, fl, sc, vd = agg["geo"], agg["network"], agg["flags"], agg["scores"], agg["verdict"]
    loc = ",".join([x for x in [geo.get("country"), geo.get("city")] if x]) or "-"
    abuse = sc.get("abuse_confidence")
    fs = sc.get("fraud_score")
    flag = {"clean": "🟢", "low": "🟡", "medium": "🟠", "high": "🔴", "unknown": "⚪"}.get(vd["risk_level"], "")
    rs = vd.get("risk_score")
    risk_txt = ("%s %d/100" % (flag, rs)) if rs is not None else (flag + " 数据不足/无法判定")
    parts = [
        agg["ip"], loc, (net.get("asn_org") or "-"),
        "type:%s" % (agg.get("ip_type") or "-"),
        "proxy:%s vpn:%s host:%s" % (_fmt_bool(fl.get("proxy")), _fmt_bool(fl.get("vpn")), _fmt_bool(fl.get("hosting"))),
        "fraud:%s" % (fs if fs is not None else "-"),
        "abuse:%s" % ((str(abuse) + "%") if abuse is not None else "-"),
        "ipsum:%s" % ("命中" if sc.get("ipsum_listed") else ("未" if sc.get("ipsum_listed") is not None else "-")),
        risk_txt,
    ]
    oc = agg.get("origin_check") or {}
    if oc.get("status") == "broadcast_mismatch":
        parts.insert(4, "广播(%s->%s)" % (oc.get("registry_country") or "?", oc.get("geo_country") or "?"))
    return " | ".join(parts)


def render_json(agg):
    return json.dumps(agg, ensure_ascii=False, indent=2)


__all__ = [
    "render_platforms", "render_regions", "render_env", "C",
    "_fmt_bool", "_color_level", "render_report", "render_brief", "render_json",
]
