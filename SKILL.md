---
name: ip-reputation-check
description: >-
  多源 IP 信誉 / 风险检测技能（v2.0 隐私加固版）。当用户给出一个 IP 并想了解它是否干净、是否代理/VPN/机房，
  或想看欺诈分、滥用记录，或需要测试出口 IP 在断开重连后是否稳定时使用本技能。
  触发词：查IP、IP检测、IP信誉、这个IP干不干净、ipinfo、iphub、scamalytics、abuseipdb、
  proxycheck、ipquery、代理检测、VPN检测、机场IP、出口IP、IP稳定性、家宽/机房判断、fraud score、
  abuse confidence、IP risk、check my IP、is this IP clean。
  一次输入即可并发聚合 18 个数据源（含 ipinfo.io、ip-api.com、ipwho.is、ipquery.io、proxycheck.io、
  scamalytics.com、RDAP、RIPEstat BGP、Tor 官方出口及免 key 滥用名单），可选接入 iphub.info、
  abuseipdb.com、Spamhaus DNSBL、VirusTotal、MaxMind GeoLite2，给出位置/ASN/代理标记/欺诈分/
  滥用置信度/规则提示分，并标注每字段的证据来源与置信度（高/中/低）。定位为「多源聚合初筛」，非权威风控判定。
license: MIT
---

# ip-reputation-check

一个纯 Python 标准库实现、隐私加固的 IP 信誉检测技能。**任意 agent 加载后，用户只需在对话里给一个 IP，
执行一条命令即可得到多源聚合的检测报告。**

## 何时使用

- 用户给出 IP，问「这个 IP 怎么样 / 干不干净 / 是不是代理 / 是不是机场」。
- 需要核对某个 IP 的地理、ASN、ISP、机房/住宅属性、RDAP 登记与 BGP 路由。
- 需要 Scamalytics 欺诈分、AbuseIPDB 滥用记录、iphub 代理判定。
- 需要测试「断开重连后出口 IP 是否保持不变」（代理/VPN 稳定性）或对节点做场景实测对比。

## 环境要求

- Python 3.8+（无第三方依赖）。
- 可选 API Key（不配则对应源自动降级/跳过，其余照常；所有密钥均自动脱敏，绝不写入日志/缓存/报错）：
  - `IPHUB_API_KEY`（iphub.info，免费注册；不配则走网站游客接口，机房/VPN 出口可能触发 Turnstile）
  - `ABUSEIPDB_API_KEY`（abuseipdb.com，免费 1000 次/天；网页版直连会 403，必须用 key）
  - `IPINFO_TOKEN`（走 `Authorization: Bearer` 请求头，提高 ipinfo 限额，可选）
  - `SCAMALYTICS_USER` + `SCAMALYTICS_KEY`（走官方 API，缺省用网页解析）
  - `IPHUB_TURNSTILE_TOKEN`（人工过 iphub 验证后拿到的 token，可选）
  - `VIRUSTOTAL_API_KEY`（可选，70+ 引擎恶意判定）
  - 地理：免 key 的 **DB-IP / ipquery.io** 已内置；最权威可接 **MaxMind GeoLite2**：`python scripts/setup_geoip.py`（设 `MAXMIND_LICENSE_KEY`，需 `pip install maxminddb`）

## 核心用法（对 agent 的硬性步骤）

当用户给出 IP（一个或多个）时，运行：

```bash
python <skill_dir>/scripts/ipcheck.py <IP> [<IP2> ...]
```

（也支持显式 `check` 子命令；直接给 IP 即可。）

1. 直接执行，不要反问、不要先讲注意事项。
2. 把命令输出（报表）原样或整理成要点回复给用户；想更精简可加 `--brief`（一行式）；需要对外分享/截图时加 `--redact`（自动打码 IP/主机名/本地 DNS IP）。
3. **回复里必须包含「站点适配度」和「置信度」**（站点适配度默认就输出，不要省略、不要等用户追问）。
4. **站点适配度是「规则推算，非实测」**：汇报时明确标注；红灯=机房/代理/VPN 易触发风控，不代表一定不可用或会封号。
5. 多 IP 时逐行/逐段列出，每个 IP 单独给结论；批量文件可加 `--workers 4` 并发。
6. 需要结构化数据或二次处理时加 `--json`；需要可分享报告可用 `--md report.md` 或 `--html report.html`。
7. 若某源被跳过（未配 key、iphub 验证码、**Spamhaus 遇 Fake-IP DNS**等），必须说明"哪项没查到/不可信"，**不能把『部分没查』当成『安全』**。

### 常用命令

```bash
# 单/多 IP 完整检测（直接给 IP 即可）
python scripts/ipcheck.py 8.8.8.8
python scripts/ipcheck.py 8.8.8.8 1.1.1.1 --brief          # 一行式简报
python scripts/ipcheck.py 8.8.8.8 --json                   # 结构化输出
python scripts/ipcheck.py 8.8.8.8 --strict-tls --no-cache  # 纯 HTTPS/DoH + 无痕不写缓存
python scripts/ipcheck.py 8.8.8.8 --redact --html out.html # 脱敏导出单文件 HTML 报告
python scripts/ipcheck.py example.com --resolve            # 解析域名后检测

# 只跑部分源（更快）
python scripts/ipcheck.py 1.2.3.4 --only ipinfo,ipquery,proxycheck,scamalytics

# 看当前出口 IP + 环境一致性（HTTPS 优先，不再默认走明文 http://ip-api.com）
python scripts/ipcheck.py myip
python scripts/ipcheck.py myip --redact
python scripts/ipcheck.py <IP> --env

# 检测完打开 abuseipdb/iphub 网页（IP 已自动带入，人工核验）
python scripts/ipcheck.py 8.8.8.8 --open
python scripts/ipcheck.py open 8.8.8.8 --all

# 批量 + 导出 CSV/Markdown/HTML / CIDR / 管道 / 本地 Web 控制台
python scripts/ipcheck.py 203.0.113.0/29 --workers 4 --brief
cat access.log | python scripts/ipcheck.py - --brief
python scripts/ipcheck.py --file ips.txt --workers 4 --csv result.csv
python scripts/ipcheck.py web --open
python scripts/ipcheck.py watch 8.8.8.8 --interval 60
python scripts/ipcheck.py watch --egress --interval 30

# 实测（可选）：从当前出口或 --proxy（支持 http/https/socks5/socks5h）真实访问站点，只读（代理凭据自动脱敏）
python scripts/ipcheck.py probe --only google,openai,x,netflix
python scripts/ipcheck.py probe --proxy socks5h://127.0.0.1:1080 --expect-ip <IP>

# 面向用途的节点体检 & 多节点对比 & 历史复测
python scripts/ipcheck.py node --scenario browse
python scripts/ipcheck.py node --scenario ai --proxy http://host:port --expect-ip <IP> --save
python scripts/ipcheck.py compare --nodes "http://p1,http://p2" --scenario ai
python scripts/ipcheck.py history --node http://p1 --scenario ai

# 运维与隐私治理
python scripts/ipcheck.py doctor            # 环境与隐私配置自检（不打印密钥明文）
python scripts/ipcheck.py cache --clear     # 查看/清理本地缓存
python scripts/ipcheck.py health            # 逐源健康检查
python scripts/selfcheck.py                 # 离线测试（含隐私回归）+ 在线冒烟

# 稳定性检测
python scripts/ipcheck.py stability --rounds 5 --interval 3
python scripts/ipcheck.py stability --interactive

# 团队共用：走自建网关（客户端无需任何源 key，Bearer 头认证）
python scripts/ipcheck.py check <IP> --gateway https://GATEWAY
```

> 分发/多人使用：**不要把个人 key 或真实自用节点 IP 写进 skill/示例/测试**。免 key 源已够用；需要 iphub/abuseipdb 精度时，
> 每人用自己的免费 key（BYOK），或由团队跑一台 `scripts/gateway.py` 统一持 key+缓存+并发合并+限流，其他人零 key 访问。

## 输出字段说明（给 agent 解释用）

| 字段 | 含义 |
|------|------|
| 位置 / ASN / ISP | 来源 MaxMind / ip-api / DB-IP / ipinfo / ipwho.is / ipquery.io，取单源整套以免跨源错配 |
| IP 类型 | 住宅 / 移动(4G/5G) / 机房云主机 / 企业 / 教育 / 政府 / Tor / VPN / 代理 |
| 登记(RDAP) | 地址资源登记组织 / 范围（"分配给谁"，非当前使用者/位置） |
| 路由(BGP) | 当前是否宣告的前缀 / 起源 ASN（含多起源 MOAS 提示，"路由归属"，非安全） |
| 云厂商 | 按 ASN/组织名识别的云/机房厂商（AWS/GCP/Azure/CF/OVH/Hetzner…），命中即机房 |
| 证据强度 | 每个字段的支持来源 / 反对来源 / 强度(高/中/低) |
| 代理 / VPN / 托管 | 数据库/规则标签（proxycheck / iphub / ip-api / ipquery），非实测 |
| 欺诈分 | Scamalytics Fraud Score（0–100，越高越脏） |
| 滥用置信度 | AbuseIPDB confidence（0–100%，需 key） |
| 规则提示分 | 经验加权规则分（代理/ VPN/ 机房/ Tor 等），**非概率、非实测**；数据不足时为"无法判定" |
| 置信度 | 地理/代理/VPN/托管/滥用 各自的 高/中/低：源等级 × 多源一致度。低=单一源或有冲突；滥用"低"≠干净 |
| 平台适配度 | 该 IP 对 社媒/AI/电商/流媒体/注册 的可用度（🟢较适合(推测)/🟡谨慎/🔴易触发风控），启发式，非平台真实判定 |
| 使用建议 | 决策化结论：能否注册/养号/爬虫/支付/流媒体（✅较适合/⚠️谨慎/⛔风险高） |

判定等级：`<20 🟢 干净` / `20–49 🟡 中低` / `50–79 🟠 中高` / `≥80 🔴 高`。

## 隐私与安全边界

- **零密钥泄露**：所有错误信息、网关日志、缓存、历史文件均经脱敏处理；`ipinfo` 使用 Bearer Header；`gateway.py` 默认禁用 URL `?token=`。
- **零代理凭据泄露**：`node --save`、`compare`、`history` 均自动把 `http://user:pass@host:port` 脱敏为 `http://***@host:port`。
- **无痕与严格 TLS**：敏感查询推荐 `--strict-tls --no-cache`；对外发报告或截图务必加 `--redact`。
- **不是权威 / 推测 vs 实测**：默认只做多源聚合初筛，非概率、非实测；仅 `probe/node/compare` 为只读实测；数据不足一律判"无法判定"。

## 作为 skill 安装

- Claude Code：把本目录放到 `~/.claude/skills/ip-reputation-check/`
- Codex：放到 `~/.codex/skills/ip-reputation-check/`
- 通用 Agents（豆包 / Trae / 等）：放到 `~/.agents/skills/ip-reputation-check/`
- 本技能只依赖 `SKILL.md` 与 `scripts/`，复制目录即生效。
