# -*- coding: utf-8 -*-
"""webui.py — 零依赖本机 Web 仪表盘（127.0.0.1 专用，无任何外链资源）。

安全边界：
- 默认仅绑定 127.0.0.1；校验 Host 与 Origin/Referer 防 DNS Rebinding 与跨站 CSRF。
- 严格 CSP + X-Frame-Options: DENY + Cache-Control: no-store。
- 所有前端渲染使用 textContent / 安全 DOM 构造，避免 XSS。
- 绝不向前端暴露任何环境变量密钥明文。
"""
import ipaddress
import json
import re
import sys
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ipcheck_lib import export as _export
from ipcheck_lib import sources as _sources
from ipcheck_lib.constants import DEFAULT_TIMEOUT, VERSION
from ipcheck_lib.env import env_consistency, get_egress_geo, get_egress_ip
from ipcheck_lib.http import set_http_options
from ipcheck_lib.privacy import mask_ip, redact_agg, redact_secrets
from ipcheck_lib.scoring import check_ip

_IP_EXTRACT_RE = re.compile(
    r"(?:\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
    r"|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b)"
)

_INDEX_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ip-reputation-check 本地控制台</title>
<style>
:root{--bg:#0b1020;--card:#121933;--fg:#e8ecf8;--muted:#9aa6c9;--bd:#232d52;--accent:#3b82f6;--ok:#1f8f5f;--warn:#c78a14;--orange:#d45b17;--bad:#c63636;}
@media (prefers-color-scheme: light){:root{--bg:#f4f6fb;--card:#ffffff;--fg:#182033;--muted:#5a6580;--bd:#dfe4f0;--accent:#2563eb;}}
*{box-sizing:border-box}
body{margin:0;padding:24px;font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:1020px;margin:0 auto}
header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:18px}
header h1{margin:0;font-size:21px}
header p{margin:2px 0 0;color:var(--muted);font-size:12px}
.panel{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;margin-bottom:18px}
textarea{width:100%;min-height:76px;padding:10px 12px;border-radius:8px;border:1px solid var(--bd);background:transparent;color:var(--fg);font:13px/1.5 ui-monospace,Consolas,monospace;resize:vertical}
.row{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-top:12px}
label.chk{display:inline-flex;align-items:center;gap:6px;font-size:13px;color:var(--muted);cursor:pointer}
button{padding:8px 16px;border:none;border-radius:8px;background:var(--accent);color:#fff;font-weight:600;cursor:pointer;font-size:13px}
button.sec{background:transparent;color:var(--fg);border:1px solid var(--bd)}
button:disabled{opacity:.55;cursor:not-allowed}
.status{font-size:13px;color:var(--muted);margin-top:8px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;margin-bottom:16px}
.head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;border-bottom:1px solid var(--bd);padding-bottom:12px;margin-bottom:12px}
.head h2{margin:0;font-size:19px;font-family:ui-monospace,Consolas,monospace}
.sub{color:var(--muted);font-size:12px;margin-top:3px}
.verdict{padding:7px 13px;border-radius:10px;color:#fff;font-weight:700;text-align:right;font-size:13px}
.verdict.clean{background:var(--ok)}.verdict.low{background:var(--warn)}.verdict.medium{background:var(--orange)}.verdict.high{background:var(--bad)}.verdict.unknown{background:#5c667d}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;margin-bottom:12px}
.kv{padding:9px 11px;border:1px solid var(--bd);border-radius:8px}
.kv span{display:block;font-size:11px;color:var(--muted)}
.kv b{font-weight:600;word-break:break-word;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px}
th,td{padding:6px 8px;border-bottom:1px solid var(--bd);text-align:left}
th{color:var(--muted)}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;color:#fff;font-weight:600}
.pill.low{background:var(--ok)}.pill.medium{background:var(--warn)}.pill.high{background:var(--bad)}
.meta{margin-top:10px;padding-top:8px;border-top:1px solid var(--bd);font-size:12px;color:var(--muted);word-break:break-word}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>ip-reputation-check 本地控制台</h1>
      <p>v__VERSION__ · 仅本机运行 · 零外链 · 多源规则初筛与证据分级（非概率、非实测）</p>
    </div>
    <div>
      <button id="btnMyip" class="sec" type="button">查当前出口 IP</button>
    </div>
  </header>

  <section class="panel">
    <textarea id="ipInput" placeholder="输入一个或多个 IP（换行、空格或逗号分隔，最多 20 个），例如：8.8.8.8&#10;1.1.1.1"></textarea>
    <div class="row">
      <button id="btnCheck" type="button">开始检测</button>
      <label class="chk"><input type="checkbox" id="optStrict"> 严格 TLS（禁明文 HTTP/UDP DNS）</label>
      <label class="chk"><input type="checkbox" id="optNoCache"> 无痕模式（不写缓存）</label>
      <label class="chk"><input type="checkbox" id="optRedact"> 脱敏打码（适合截图分享）</label>
      <button id="btnExpJson" class="sec" type="button" disabled>导出 JSON</button>
      <button id="btnExpMd" class="sec" type="button" disabled>导出 Markdown</button>
    </div>
    <div id="status" class="status">就绪</div>
  </section>

  <div id="results"></div>
</div>

<script>
let lastResults = [];
const $ = id => document.getElementById(id);
const el = (tag, cls, txt) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (txt !== undefined && txt !== null) n.textContent = String(txt);
  return n;
};
const fmtBool = v => v === true ? "是" : (v === false ? "否" : "未知");
const lvlCn = l => ({high:"高", medium:"中", low:"低", unknown:"未知"}[l] || "-");

function renderCards(items) {
  const box = $("results");
  box.textContent = "";
  items.forEach(agg => {
    const card = el("section", "card");
    const head = el("div", "head");
    const left = el("div");
    left.appendChild(el("h2", "", agg.ip + (agg.redacted ? "  [已脱敏]" : "")));
    left.appendChild(el("div", "sub", "查询时间: " + (agg.generated_at || "-") + " · IP 类型: " + (agg.ip_type || "-")));
    const vd = agg.verdict || {};
    const vtxt = (vd.risk_score !== null && vd.risk_score !== undefined) ? (vd.risk_score + "/100 " + (vd.label || "")) : (vd.label || "-");
    const right = el("div", "verdict " + (vd.risk_level || "unknown"), vtxt);
    head.appendChild(left); head.appendChild(right);
    card.appendChild(head);

    const geo = agg.geo || {}, net = agg.network || {}, fl = agg.flags || {}, sc = agg.scores || {}, oc = agg.origin_check || {}, conf = agg.confidence || {};
    const loc = [geo.country, geo.region, geo.city].filter(Boolean).join(" ") || "-";
    const grid = el("div", "grid");
    const kvs = [
      ["位置 / 时区", loc + (geo.timezone ? " (" + geo.timezone + ")" : "")],
      ["ASN / 组织", net.asn_org || "-"],
      ["ISP / 云厂商", (net.isp || "-") + " / " + (net.cloud || "-")],
      ["归属一致 (原生/广播)", oc.label || "-"],
      ["数据库标签(非实测)", "Proxy:" + fmtBool(fl.proxy) + " · VPN:" + fmtBool(fl.vpn) + " · Hosting:" + fmtBool(fl.hosting) + " · Tor:" + fmtBool(fl.tor)],
      ["欺诈 / 滥用", "Scamalytics:" + (sc.fraud_score ?? "-") + " · AbuseIPDB:" + (sc.abuse_confidence ?? "-") + " · IPsum:" + (sc.ipsum_listed ? ("命中(" + sc.ipsum_score + ")") : (sc.ipsum_listed === false ? "未命中" : "-"))],
      ["登记 (RDAP)", (net.registry && net.registry.handle) ? (net.registry.handle + " / " + (net.registry.org || net.registry.name || "-")) : "-"],
      ["置信度", "地理:" + lvlCn((conf.geo||{}).level) + " · 代理:" + lvlCn((conf.proxy||{}).level) + " · VPN:" + lvlCn((conf.vpn||{}).level) + " · 托管:" + lvlCn((conf.hosting||{}).level) + " · 滥用:" + lvlCn((conf.abuse||{}).level)],
    ];
    kvs.forEach(([k, v]) => {
      const kv = el("div", "kv");
      kv.appendChild(el("span", "", k));
      kv.appendChild(el("b", "", v));
      grid.appendChild(kv);
    });
    card.appendChild(grid);

    const plats = agg.platforms || [];
    if (plats.length) {
      const tbl = el("table");
      const thr = el("tr");
      ["平台", "规则提示(非实测)", "说明"].forEach(h => thr.appendChild(el("th", "", h)));
      const thead = el("thead"); thead.appendChild(thr); tbl.appendChild(thead);
      const tbody = el("tbody");
      plats.forEach(p => {
        const tr = el("tr");
        tr.appendChild(el("td", "", p.platform));
        const td = el("td"); td.appendChild(el("span", "pill " + (p.level || "low"), p.label));
        tr.appendChild(td);
        tr.appendChild(el("td", "", p.note || ""));
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      card.appendChild(tbl);
    }

    const ok = (agg.sources || []).filter(s => s.ok).map(s => s.source);
    const bad = (agg.sources || []).filter(s => !s.ok).map(s => s.source + "(" + (s.error || "跳过") + ")");
    const meta = el("div", "meta");
    meta.appendChild(el("div", "", "成功源(" + ok.length + "): " + (ok.join(", ") || "无")));
    if (bad.length) meta.appendChild(el("div", "", "跳过源: " + bad.join(", ")));
    card.appendChild(meta);
    box.appendChild(card);
  });
}

function downloadText(filename, text, mime) {
  const blob = new Blob([text], {type: mime});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

$("btnCheck").onclick = async () => {
  const raw = $("ipInput").value.trim();
  if (!raw) { $("status").textContent = "请先输入至少一个 IP"; return; }
  $("btnCheck").disabled = true;
  $("status").textContent = "正在并发查询 18 个数据源...";
  try {
    const resp = await fetch("/api/check", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        text: raw,
        strict_tls: $("optStrict").checked,
        no_cache: $("optNoCache").checked,
        redact: $("optRedact").checked
      })
    });
    const d = await resp.json();
    if (!resp.ok) throw new Error(d.error || "请求失败");
    lastResults = d.results || [];
    renderCards(lastResults);
    $("btnExpJson").disabled = lastResults.length === 0;
    $("btnExpMd").disabled = lastResults.length === 0;
    $("status").textContent = "完成：已检测 " + lastResults.length + " 个 IP";
  } catch (e) {
    $("status").textContent = "错误: " + e.message;
  } finally {
    $("btnCheck").disabled = false;
  }
};

$("btnMyip").onclick = async () => {
  $("btnMyip").disabled = true;
  $("status").textContent = "正在查询当前出口 IP（HTTPS 优先）...";
  try {
    const qs = new URLSearchParams({
      strict_tls: $("optStrict").checked ? "1" : "0",
      redact: $("optRedact").checked ? "1" : "0"
    });
    const resp = await fetch("/api/myip?" + qs);
    const d = await resp.json();
    if (!resp.ok) throw new Error(d.error || "查询失败");
    $("status").textContent = "当前出口: " + d.egress_ip + " (" + ((d.geo && d.geo.country) || "-") + " " + ((d.geo && d.geo.city) || "") + ")";
    if (!d.redacted && d.egress_ip) $("ipInput").value = d.egress_ip;
  } catch (e) {
    $("status").textContent = "出口查询失败: " + e.message;
  } finally {
    $("btnMyip").disabled = false;
  }
};

$("btnExpJson").onclick = () => downloadText("ipcheck-report.json", JSON.stringify(lastResults, null, 2), "application/json");
$("btnExpMd").onclick = async () => {
  const resp = await fetch("/api/export/md", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({results: lastResults})
  });
  if (resp.ok) downloadText("ipcheck-report.md", await resp.text(), "text/markdown");
};
</script>
</body>
</html>
""".replace("__VERSION__", VERSION)


def _extract_valid_ips(text, max_count=20):
    seen = []
    seen_set = set()
    for token in _IP_EXTRACT_RE.findall(text or ""):
        try:
            norm = ipaddress.ip_address(token).compressed
        except ValueError:
            continue
        if norm not in seen_set:
            seen_set.add(norm)
            seen.append(norm)
            if len(seen) >= max_count:
                break
    return seen


def _is_allowed_local_origin(host_hdr, origin_hdr, bound_host, port):
    """防止 DNS Rebinding 与跨站 CSRF：校验 Host 与 Origin 均为本机绑定地址。"""
    allowed_hosts = {
        "%s:%d" % (bound_host, port),
        "127.0.0.1:%d" % port,
        "localhost:%d" % port,
        "[::1]:%d" % port,
    }
    if host_hdr and host_hdr.strip().lower() not in allowed_hosts:
        return False
    if origin_hdr:
        u = urllib.parse.urlparse(origin_hdr)
        if (u.netloc or "").strip().lower() not in allowed_hosts:
            return False
    return True


def make_handler(bound_host="127.0.0.1", port=8788, timeout=DEFAULT_TIMEOUT):
    class WebUIHandler(BaseHTTPRequestHandler):
        server_version = "ipcheck-webui/" + VERSION

        def _sec_headers(self):
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")

        def _send_bytes(self, code, data, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self._sec_headers()
            self.end_headers()
            try:
                self.wfile.write(data)
            except Exception:
                pass

        def _send_json(self, code, obj):
            self._send_bytes(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                             "application/json; charset=utf-8")

        def _check_origin(self):
            if not _is_allowed_local_origin(
                self.headers.get("Host", ""), self.headers.get("Origin", ""), bound_host, port
            ):
                self._send_json(403, {"error": "forbidden origin/host"})
                return False
            return True

        def do_GET(self):
            if not self._check_origin():
                return
            u = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(u.query)
            if u.path in ("/", "/index.html"):
                return self._send_bytes(200, _INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
            if u.path == "/api/health":
                return self._send_json(200, {"ok": True, "version": VERSION, "sources": len(_sources.ALL_SOURCES)})
            if u.path == "/api/myip":
                strict = qs.get("strict_tls", ["0"])[0] == "1"
                redact = qs.get("redact", ["0"])[0] == "1"
                set_http_options(strict_tls=strict)
                try:
                    ip, via = get_egress_ip(timeout)
                    if not ip:
                        return self._send_json(502, {"error": "无法获取出口 IP"})
                    geo = get_egress_geo(ip, timeout=timeout)
                    env = env_consistency(geo)
                finally:
                    set_http_options(strict_tls=False)
                if redact:
                    ip = mask_ip(ip)
                    if isinstance(env.get("dns"), dict) and env["dns"].get("ip"):
                        env["dns"]["ip"] = mask_ip(env["dns"]["ip"])
                return self._send_json(200, {"egress_ip": ip, "via": via, "geo": geo, "env": env, "redacted": redact})
            return self._send_json(404, {"error": "not found"})

        def do_POST(self):
            if not self._check_origin():
                return
            u = urllib.parse.urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._send_json(400, {"error": "invalid content-length"})
            if length <= 0 or length > 2 * 1024 * 1024:
                return self._send_json(400, {"error": "invalid body size"})
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                return self._send_json(400, {"error": "invalid json"})

            if u.path == "/api/export/md":
                rows = body.get("results") or []
                md = _export.render_markdown(rows)
                return self._send_bytes(200, md.encode("utf-8"), "text/markdown; charset=utf-8")

            if u.path == "/api/check":
                ips = body.get("ips")
                if not ips:
                    ips = _extract_valid_ips(body.get("text", ""), max_count=20)
                else:
                    clean = []
                    for x in ips[:20]:
                        try:
                            clean.append(ipaddress.ip_address(str(x).strip()).compressed)
                        except ValueError:
                            continue
                    ips = clean
                if not ips:
                    return self._send_json(400, {"error": "未识别到有效 IP"})
                strict = bool(body.get("strict_tls"))
                no_cache = bool(body.get("no_cache"))
                redact = bool(body.get("redact"))
                only = body.get("only") or None
                if only:
                    only = [x for x in only if x in _sources.SOURCES] or None
                set_http_options(strict_tls=strict)
                out = []
                try:
                    for ip in ips:
                        agg = check_ip(ip, only=only, timeout=timeout, no_cache=no_cache)
                        if redact:
                            agg = redact_agg(agg)
                        out.append(agg)
                finally:
                    set_http_options(strict_tls=False)
                return self._send_json(200, {"results": out})

            return self._send_json(404, {"error": "not found"})

        def log_message(self, fmt, *args):
            sys.stderr.write("[webui %s] %s\n" % (self.address_string(), redact_secrets(fmt % args)))

    return WebUIHandler


def serve_webui(host="127.0.0.1", port=8788, timeout=DEFAULT_TIMEOUT, open_browser=False):
    handler = make_handler(bound_host=host, port=port, timeout=timeout)
    srv = ThreadingHTTPServer((host, port), handler)
    url = "http://%s:%d/" % (host, port)
    print("ipcheck 本地控制台监听 %s（Ctrl+C 停止）" % url)
    if host not in ("127.0.0.1", "::1", "localhost"):
        print("⚠️ 警告：Web UI 仅建议绑定 127.0.0.1 本机访问！", file=sys.stderr)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
        srv.shutdown()
    return 0


__all__ = ["make_handler", "serve_webui", "_extract_valid_ips", "_is_allowed_local_origin"]
