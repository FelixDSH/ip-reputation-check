# -*- coding: utf-8 -*-
"""export.py — 零依赖 Markdown 与单文件 HTML 可视化报告导出（全量 XSS 转义）。"""
import html as _html

from ipcheck_lib.constants import SOURCE_LABEL, VERSION


def _b(v):
    if v is True:
        return "是"
    if v is False:
        return "否"
    return "未知"


def _lvl_cn(lvl):
    return {"high": "高", "medium": "中", "low": "低", "unknown": "未知"}.get(lvl, "-")


def _md_esc(v):
    return str(v if v is not None else "-").replace("|", "\\|").replace("\n", " ")


def render_markdown(aggs):
    """把一个或多个聚合结果渲染为 GitHub Flavored Markdown 报告。"""
    if isinstance(aggs, dict):
        aggs = [aggs]
    lines = ["# IP 信誉检测报告", "",
             "> 多源规则初筛与证据分级，非概率、非实测；由 `ip-reputation-check v%s` 生成。" % VERSION, ""]
    for agg in aggs:
        geo = agg.get("geo") or {}
        net = agg.get("network") or {}
        fl = agg.get("flags") or {}
        sc = agg.get("scores") or {}
        vd = agg.get("verdict") or {}
        conf = agg.get("confidence") or {}
        loc = " ".join(x for x in (geo.get("country"), geo.get("region"), geo.get("city")) if x) or "-"
        rs = vd.get("risk_score")
        verdict = ("%d/100 %s" % (rs, vd.get("label", ""))) if rs is not None else vd.get("label", "")
        tag = " `[已脱敏]`" if agg.get("redacted") else ""
        lines.append("## `%s`%s" % (agg.get("ip", "-"), tag))
        lines.append("")
        lines.append("| 维度 | 结果 |")
        lines.append("|---|---|")
        lines.append("| 查询时间 | %s |" % _md_esc(agg.get("generated_at") or "-"))
        lines.append("| 位置 / 时区 | %s (%s) |" % (_md_esc(loc), _md_esc(geo.get("timezone") or "-")))
        lines.append("| ASN / 组织 | %s |" % _md_esc(net.get("asn_org") or "-"))
        lines.append("| ISP / 云厂商 | %s / %s |" % (_md_esc(net.get("isp") or "-"), _md_esc(net.get("cloud") or "-")))
        lines.append("| IP 类型 | %s |" % _md_esc(agg.get("ip_type") or "-"))
        oc = agg.get("origin_check") or {}
        if oc.get("status") and oc["status"] != "unknown":
            lines.append("| 归属一致(RDAP vs Geo) | %s |" % _md_esc(oc.get("label")))
        lines.append("| 数据库标签 | Proxy=%s / VPN=%s / Hosting=%s / Mobile=%s / Tor=%s |" % (
            _b(fl.get("proxy")), _b(fl.get("vpn")), _b(fl.get("hosting")),
            _b(fl.get("mobile")), _b(fl.get("tor"))))
        lines.append("| 欺诈 / 滥用 | Scamalytics=%s · AbuseIPDB=%s · IPsum=%s |" % (
            (str(sc["fraud_score"]) + "/100") if sc.get("fraud_score") is not None else "-",
            (str(sc["abuse_confidence"]) + "%") if sc.get("abuse_confidence") is not None else "-",
            ("命中(%s)" % sc.get("ipsum_score")) if sc.get("ipsum_listed") else (
                "未命中" if sc.get("ipsum_listed") is not None else "-")))
        lines.append("| 规则提示分 | **%s** (经验规则分，非概率) |" % _md_esc(verdict))
        lines.append("| 置信度 | 地理:%s / 代理:%s / VPN:%s / 托管:%s / 滥用:%s |" % (
            _lvl_cn((conf.get("geo") or {}).get("level")),
            _lvl_cn((conf.get("proxy") or {}).get("level")),
            _lvl_cn((conf.get("vpn") or {}).get("level")),
            _lvl_cn((conf.get("hosting") or {}).get("level")),
            _lvl_cn((conf.get("abuse") or {}).get("level"))))
        lines.append("")

        evd = agg.get("evidence") or {}
        if evd:
            lines.append("### 证据来源")
            lines.append("")
            lines.append("| 字段 | 适用来源 | 强度 | 性质 |")
            lines.append("|---|---|---|---|")
            for k, cn in (("geo", "地理"), ("proxy", "代理"), ("vpn", "VPN"),
                          ("hosting", "托管"), ("tor", "Tor"), ("abuse", "滥用")):
                e = evd.get(k) or {}
                lines.append("| %s | %s | %s | %s |" % (
                    cn, _md_esc(", ".join(e.get("sources") or []) or "-"),
                    _lvl_cn(e.get("level")), _md_esc(e.get("applicability") or "-")))
            lines.append("")

        plats = agg.get("platforms") or []
        if plats:
            lines.append("### 站点适配度（规则推算，非实测）")
            lines.append("")
            lines.append("| 平台 | 提示 | 说明 |")
            lines.append("|---|---|---|")
            for p in plats:
                lines.append("| %s | %s | %s |" % (
                    _md_esc(p.get("platform")), _md_esc(p.get("label")), _md_esc(p.get("note"))))
            lines.append("")

        ok = [SOURCE_LABEL.get(r["source"], r["source"]) for r in agg.get("sources") or [] if r.get("ok")]
        bad = ["%s(%s)" % (SOURCE_LABEL.get(r["source"], r["source"]), r.get("error") or "失败")
               for r in agg.get("sources") or [] if not r.get("ok")]
        lines.append("- **数据源成功**: %s" % (", ".join(ok) if ok else "无"))
        if bad:
            lines.append("- **数据源跳过**: %s" % ", ".join(bad))
        lines.append("")
    return "\n".join(lines)


def write_markdown(aggs, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_markdown(aggs))
    return path


def _e(v):
    return _html.escape("" if v is None else str(v), quote=True)


def _badge_cls(level):
    return {"clean": "ok", "low": "warn", "medium": "orange", "high": "bad", "unknown": "muted"}.get(level, "muted")


def render_html(aggs):
    """生成零外部依赖、离线可看的单文件 HTML 报告（全部字段经 html.escape 防 XSS）。"""
    if isinstance(aggs, dict):
        aggs = [aggs]
    cards = []
    for agg in aggs:
        geo = agg.get("geo") or {}
        net = agg.get("network") or {}
        fl = agg.get("flags") or {}
        sc = agg.get("scores") or {}
        vd = agg.get("verdict") or {}
        conf = agg.get("confidence") or {}
        loc = " ".join(x for x in (geo.get("country"), geo.get("region"), geo.get("city")) if x) or "-"
        rs = vd.get("risk_score")
        verdict_txt = ("%d/100 %s" % (rs, vd.get("label", ""))) if rs is not None else vd.get("label", "")
        bcls = _badge_cls(vd.get("risk_level"))
        redact_pill = '<span class="pill muted">已脱敏</span>' if agg.get("redacted") else ""

        reg = net.get("registry") or {}
        rt = net.get("routing") or {}
        oc = agg.get("origin_check") or {}
        oc_txt = oc.get("label") if oc.get("status") and oc["status"] != "unknown" else "-"
        reg_txt = "%s / %s / %s" % (reg.get("handle") or "-", reg.get("range") or "-",
                                    reg.get("org") or reg.get("name") or "-") if reg else "-"
        rt_txt = ("%s (announced=%s, AS%s %s)" % (
            rt.get("prefix") or "-", rt.get("announced"), rt.get("origin_asn") or "?",
            rt.get("origin_holder") or "-")) if rt else "-"

        ev_rows = []
        evd = agg.get("evidence") or {}
        for k, cn in (("geo", "地理"), ("proxy", "代理"), ("vpn", "VPN"),
                      ("hosting", "托管"), ("tor", "Tor"), ("abuse", "滥用")):
            e = evd.get(k) or {}
            ev_rows.append(
                "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                % (_e(cn), _e(", ".join(e.get("sources") or []) or "-"),
                   _e(_lvl_cn(e.get("level"))), _e(e.get("applicability") or "-"))
            )

        plat_rows = []
        for p in agg.get("platforms") or []:
            pcls = {"low": "ok", "medium": "warn", "high": "bad"}.get(p.get("level"), "muted")
            plat_rows.append(
                '<tr><td>%s</td><td><span class="pill %s">%s</span></td><td>%s</td></tr>'
                % (_e(p.get("platform")), pcls, _e(p.get("label")), _e(p.get("note")))
            )

        ok = [SOURCE_LABEL.get(r["source"], r["source"]) for r in agg.get("sources") or [] if r.get("ok")]
        bad = ["%s (%s)" % (SOURCE_LABEL.get(r["source"], r["source"]), r.get("error") or "失败")
               for r in agg.get("sources") or [] if not r.get("ok")]

        cards.append("""
<section class="card">
  <div class="head">
    <div>
      <h2>%s %s</h2>
      <div class="sub">查询时间: %s · IP 类型: <strong>%s</strong></div>
    </div>
    <div class="verdict %s">%s<div class="tiny">经验规则分，非概率</div></div>
  </div>
  <div class="grid">
    <div class="kv"><span>位置 / 时区</span><b>%s (%s)</b></div>
    <div class="kv"><span>ASN / 组织</span><b>%s</b></div>
    <div class="kv"><span>ISP / 云厂商</span><b>%s / %s</b></div>
    <div class="kv"><span>数据库标签</span><b>Proxy:%s · VPN:%s · Hosting:%s · Mobile:%s · Tor:%s</b></div>
    <div class="kv"><span>登记 (RDAP)</span><b>%s</b></div>
    <div class="kv"><span>归属一致 (原生/广播)</span><b>%s</b></div>
    <div class="kv"><span>路由 (BGP)</span><b>%s</b></div>
    <div class="kv"><span>欺诈 / 滥用</span><b>Scamalytics:%s · AbuseIPDB:%s · IPsum:%s</b></div>
    <div class="kv"><span>置信度</span><b>地理:%s · 代理:%s · VPN:%s · 托管:%s · 滥用:%s</b></div>
  </div>
  %s
  %s
  <div class="meta">
    <div><b>数据源成功:</b> %s</div>
    %s
  </div>
</section>
""" % (
            _e(agg.get("ip", "-")), redact_pill,
            _e(agg.get("generated_at") or "-"), _e(agg.get("ip_type") or "-"),
            bcls, _e(verdict_txt),
            _e(loc), _e(geo.get("timezone") or "-"),
            _e(net.get("asn_org") or "-"),
            _e(net.get("isp") or "-"), _e(net.get("cloud") or "-"),
            _e(_b(fl.get("proxy"))), _e(_b(fl.get("vpn"))), _e(_b(fl.get("hosting"))),
            _e(_b(fl.get("mobile"))), _e(_b(fl.get("tor"))),
            _e(reg_txt), _e(oc_txt), _e(rt_txt),
            _e(("%s/100" % sc["fraud_score"]) if sc.get("fraud_score") is not None else "-"),
            _e(("%s%%" % sc["abuse_confidence"]) if sc.get("abuse_confidence") is not None else "-"),
            _e(("命中(%s)" % sc.get("ipsum_score")) if sc.get("ipsum_listed") else (
                "未命中" if sc.get("ipsum_listed") is not None else "-")),
            _e(_lvl_cn((conf.get("geo") or {}).get("level"))),
            _e(_lvl_cn((conf.get("proxy") or {}).get("level"))),
            _e(_lvl_cn((conf.get("vpn") or {}).get("level"))),
            _e(_lvl_cn((conf.get("hosting") or {}).get("level"))),
            _e(_lvl_cn((conf.get("abuse") or {}).get("level"))),
            ('<h3>字段证据来源</h3><table><thead><tr><th>字段</th><th>适用来源</th><th>强度</th><th>性质</th></tr></thead><tbody>%s</tbody></table>' % "".join(ev_rows)) if ev_rows else "",
            ('<h3>站点适配度（规则推算，非实测）</h3><table><thead><tr><th>平台</th><th>提示</th><th>说明</th></tr></thead><tbody>%s</tbody></table>' % "".join(plat_rows)) if plat_rows else "",
            _e(", ".join(ok) if ok else "无"),
            ("<div><b>数据源跳过:</b> %s</div>" % _e(", ".join(bad))) if bad else "",
        ))

    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IP 信誉检测报告</title>
<style>
:root{--bg:#0b1020;--card:#121933;--fg:#e8ecf8;--muted:#9aa6c9;--bd:#232d52;--ok:#1f8f5f;--warn:#c78a14;--orange:#d45b17;--bad:#c63636;}
@media (prefers-color-scheme: light){:root{--bg:#f4f6fb;--card:#ffffff;--fg:#182033;--muted:#5a6580;--bd:#dfe4f0;}}
*{box-sizing:border-box}
body{margin:0;padding:24px;font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:980px;margin:0 auto}
header{margin-bottom:20px}
header h1{margin:0 0 6px;font-size:22px}
header p{margin:0;color:var(--muted);font-size:13px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:20px;margin-bottom:20px}
.head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;border-bottom:1px solid var(--bd);padding-bottom:14px;margin-bottom:14px}
.head h2{margin:0 0 4px;font-size:20px;font-family:ui-monospace,Consolas,monospace}
.sub{color:var(--muted);font-size:13px}
.verdict{padding:8px 14px;border-radius:10px;font-weight:700;text-align:right;color:#fff}
.verdict.ok{background:var(--ok)}.verdict.warn{background:var(--warn)}.verdict.orange{background:var(--orange)}.verdict.bad{background:var(--bad)}.verdict.muted{background:#5c667d}
.tiny{font-size:11px;font-weight:400;opacity:.9}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:10px;margin-bottom:14px}
.kv{padding:10px 12px;border:1px solid var(--bd);border-radius:8px}
.kv span{display:block;font-size:12px;color:var(--muted);margin-bottom:2px}
.kv b{font-weight:600;word-break:break-word}
h3{font-size:14px;margin:16px 0 8px}
table{width:100%%;border-collapse:collapse;font-size:13px}
th,td{padding:7px 10px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;color:#fff;font-weight:600;vertical-align:middle}
.pill.ok{background:var(--ok)}.pill.warn{background:var(--warn)}.pill.bad{background:var(--bad)}.pill.muted{background:#5c667d}
.meta{margin-top:14px;padding-top:10px;border-top:1px solid var(--bd);font-size:12px;color:var(--muted);word-break:break-word}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>IP 信誉检测报告</h1>
    <p>多源聚合初筛与证据分级，非概率、非实测；“干净/风险”仅表示证据倾向，不等于安全结论。（ip-reputation-check v%s）</p>
  </header>
  %s
</div>
</body>
</html>
""" % (_e(VERSION), "\n".join(cards))


def write_html(aggs, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_html(aggs))
    return path


__all__ = ["render_markdown", "write_markdown", "render_html", "write_html"]
