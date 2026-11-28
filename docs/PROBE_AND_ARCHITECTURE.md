# IP 质量与网络环境全维探测平台 — 需求报告与轻量化技术栈方案

> **定位**：自建轻量化 IP 质量与网络环境综合探测网站。功能覆盖目标截图（DigVPS / IPQuality 维度），并完整整合 **IPPure**（纯净度系数 / 出口分布 / 风险评估）、**IPLark**（多库对比 / 代理特征 / 浏览器指纹 / DNS & WebRTC 泄露）与 **IPQuality**（多源 ISP 类型 / 黑名单 / 原生 IP / 流媒体与 AI 解锁 / 邮局连通性）的核心能力。

---

## 一、项目需求报告（PRD）

### 1.1 核心使用场景

1. **访客即开即测（Web 自动体检）**：用户打开网站自动检测当前网络出口 IP（IPv4/IPv6）、多源归属地与原生属性、ISP 类型、多源风险/纯净度评分、WebRTC/DNS/HTTP 头泄露、分流出口及浏览器指纹一致性。
2. **指定 IP 深度查询（任意 IP 体检）**：用户输入任意公网 IPv4/IPv6，查看基础信息、多源 ISP 类型矩阵、多源风险分、DNSBL 黑名单扫描及综合纯净度评分。
3. **目标节点主动探测与报告归档（VPS / 代理精准解锁）**：通过一行探针脚本（`curl | bash`）在目标 VPS 上直接完成 AI/流媒体精准解锁与 25 端口检测，并自动上报生成唯一短链报告（类似 DigVPS 测评卡片）。
4. **轻量 API 调用（可选）**：对外或对内提供标准化 JSON 接口，便于脚本/监控工具集成。

### 1.2 关键技术边界说明（必须前置明确）

| 能力类别 | 网页纯后端/浏览器能否直接完成 | 原因与解决机制 |
| :--- | :---: | :--- |
| 基础信息 / 原生 IP / ISP 类型 / 风险分 / DNSBL | ✅ **完全支持** | 后端根据访客 IP 或查询 IP 并行聚合本地库、RDAP、DNSBL 与第三方情报 API |
| WebRTC 泄露 / 浏览器指纹 / 时区语言一致性 | ✅ **完全支持** | 访客浏览器端 JS 直接执行并与后端 GeoIP 结果交叉比对 |
| DNS 泄露 / 双栈 IPv4 & IPv6 / 多路分流出口 | ✅ **完全支持** | 配合独立 `v4.`/`v6.` 回显域名与微型权威 DNS（`*.dns.`）捕获递归解析器 IP |
| **精准服务解锁（Netflix 地区/非自制剧、ChatGPT/Gemini 城市、Disney+、TikTok 等）** | ⚠️ **浏览器受 CORS 限制，仅能测连通性与延迟** | **必须从目标 IP 真实发起请求**：① 网页端展示浏览器侧连通性/延迟；② 提供 **VPS 一键探针脚本上报**（或可选用户输入代理由服务端代测）实现 100% 精准解锁探测 |
| **TCP 25 端口 & 邮局发信连通性** | ⚠️ **仅目标主机自身可测** | 由 VPS 一键探针在目标机本地执行并随报告一并上报 |

---

## 二、全量探测点清单（7 大维度 · 44 项指标）

执行侧标记：**S** = 服务端聚合/被动探测，**B** = 浏览器端探测，**A** = 目标节点主动探针（VPS 脚本或指定代理）。

### 维度 1：基础信息与原生属性（Basic Info & Native IP）

| 编号 | 探测点 | 判定逻辑与输出规格 | 参考对标 | 执行侧 |
| :--- | :--- | :--- | :--- | :---: |
| 1.1 | 双栈出口 IP | 独立探测 IPv4 / IPv6 公网出口地址 | IPPure / IPLark | B + S |
| 1.2 | AS 编号 & AS 组织 | 自治系统号（如 `AS21949`）及所属组织名称 | 图例 / 全部 | S |
| 1.3 | 注册地 vs 使用地 | 分别给出 RIR 注册国家与 GeoIP 实际使用国家 | 图例 / IPQuality | S |
| 1.4 | **原生 IP / 广播 IP 判定** | 对比 RIR/RDAP 注册国家与多源 GeoIP 多数表决使用国家；一致=「原生 IP」，不一致=「广播 IP」 | 图例 / IPQuality | S |
| 1.5 | 州省 / 城市 / 经纬度 | 细粒度地理位置信息 | 图例 / IPPure | S |
| 1.6 | 多源归属地交叉对比 | 并列展示 MaxMind、IPinfo、IP2Location、ipapi、DB-IP 等定位差异（识别“定位漂移”） | IPLark | S |
| 1.7 | rDNS (PTR) & CIDR 网段 | 反向域名解析、路由前缀网段、RPKI ROA 状态 | IPQuality | S |

### 维度 2：ISP 属性矩阵（使用类型 / 公司类型）

完整复刻图例双列（`使用 / 公司`）多库横向对照结构，消除单库误判：

| 编号 | 探测源 | 采集字段 | 标准化分类标签 | 免费额度 |
| :--- | :--- | :--- | :--- | :--- |
| 2.1 | **AbuseIPDB** | `usageType` | 家宽 / 商业 / 机房 / 移动 / 教育 / 政府 | 1,000 次/天 |
| 2.2 | **IP2Location** | `usage_type` + `proxy_type` | 家宽 / 商业 / 机房 / 移动 / 教育 | 30,000 次/月或 LITE 库 |
| 2.3 | **ipapi (ipapi.is)** | `asn.type` + `company.type` + `is_datacenter` | 使用类型 / 公司类型双列 | 1,000 次/天 |
| 2.4 | **ipdata** | `asn.type` + `threat` | 家宽 / 商业 / 机房 / 教育 | 1,500 次/天 |
| 2.5 | **IPinfo** | `asn.type` + `company.type` + `privacy` | 使用类型 / 公司类型双列 | Lite 无限 / Core 50k/月 |
| 2.6 | **Ipregistry** | `connection.type` + `company.type` | 使用类型 / 公司类型双列 | 注册赠 10 万次 |

### 维度 3：风险度、纯净度与黑名单（Risk & Purity）

| 编号 | 探测点 | 分值与等级规格 | 原理 / 数据源 | 执行侧 |
| :--- | :--- | :--- | :--- | :---: |
| 3.1 | **AbuseIPDB 置信分** | `0 ~ 100`（极低 / 低 / 中 / 高） | AbuseIPDB API v2 | S |
| 3.2 | **DB-IP 风险等级** | `low / medium / high` | DB-IP 风险库 / API | S |
| 3.3 | **IP2Location 欺诈分** | `0 ~ 99` + 代理类型标签 | IP2Location.io API | S |
| 3.4 | **ipapi 滥用评分** | 归一化 `0 ~ 100`（极低 / 低 / 中 / 高） | ipapi.is `abuser_score` | S |
| 3.5 | **Scamalytics 欺诈分** | `0 ~ 100`（低 / 中 / 高 / 极高） | Scamalytics API | S |
| 3.6 | **综合纯净度系数** | `0% ~ 100%`（对标 IPPure 系数，越低越纯净或以纯净分展示） | 自研加权聚合算法 | S |
| 3.7 | **风险因子标签矩阵** | Proxy / VPN / Tor / Relay / Datacenter / Crawler / Abuser / Bogon | 多源 threat 布尔合并 | S |
| 3.8 | **DNSBL 实时黑名单扫描** | 并发扫描 Spamhaus ZEN、Barracuda、SpamCop、SORBS、UCEPROTECT、DroneBL、PSBL 等 **15~30+ RBL** | 后端直连 UDP/DNS 倒序查询（**完全免费无配额**） | S |

> **综合风险/纯净度加权模型**：
> $$\text{RiskIndex} = 0.45 \times \overline{S_{\text{api}}} + 0.25 \times S_{\text{dnsbl}} + 0.20 \times S_{\text{type}} + 0.10 \times S_{\text{broadcast}}$$
> 纯净度评分 $= 100 - \text{RiskIndex}$（支持透明展示各项扣分来源）。

### 维度 4：流媒体与 AI 服务解锁（Service Unlock）

完整覆盖图例全部 9 项，并预留可扩展插件槽位：

| 编号 | 服务 | 目标输出规格（对标图例） | 探测判定依据 | 执行侧 |
| :--- | :--- | :--- | :--- | :---: |
| 4.1 | **ChatGPT** | 解锁（Web/App）· 国家码 / 屏蔽 | `chatgpt.com/cdn-cgi/trace` + iOS/Web API 状态码 | A（B 仅测延迟） |
| 4.2 | **Claude** | 解锁 / 地区不可用 / CF 拦截 | `claude.ai/login` 状态码及 `cdn-cgi/trace` 国家校验 | A |
| 4.3 | **Gemini** | 解锁 · 精准城市（如 `Markham, ON, Canada`） / 屏蔽 | `gemini.google.com` 响应地区及定位字段 | A |
| 4.4 | **Netflix** | 完整解锁 · 国家 / 仅自制剧 / 屏蔽 | 非自制剧（如 `70143836`）与自制剧（`80018499`）状态码与地区头 | A |
| 4.5 | **Disney+** | 解锁 · 国家 / 屏蔽 | 首页跳转与 `inSupportedLocation` 判定 | A |
| 4.6 | **PrimeVideo** | 解锁 · 国家 / 屏蔽 | `primevideo.com` `currentTerritory` 与可用性标记 | A |
| 4.7 | **YouTube** | Premium 解锁 · 国家 / 是否送中 | `youtube.com/premium` 提取 `INNERTUBE_CONTEXT_GL` | A |
| 4.8 | **TikTok** | 解锁 · 国家 / 屏蔽 | `tiktok.com` 首页/Trace 区域字段 | A |
| 4.9 | **Reddit** | 解锁 / IP 封禁 (403) | `www.reddit.com` 拦截策略页检测 | A |
| 4.10 | **扩展插件池** | Spotify / HBO Max / Steam 货币区 / Copilot / Wikipedia | 插件化探测规则，按需开关 | A |

### 维度 5：代理泄露与分流出口（Leak & Routing — IPPure / IPLark 核心）

| 编号 | 探测点 | 探测目的 | 技术实现方式 | 执行侧 |
| :--- | :--- | :--- | :--- | :---: |
| 5.1 | **多路分流出口检测** | 检查直连/国际/Cloudflare/AI 路径是否走不同出口 IP | 并发请求不同分流回显端点对比返回 IP | B + S |
| 5.2 | **WebRTC 泄露检测** | 检查是否绕过代理暴露本地内网或真实公网 IP | 浏览器 `RTCPeerConnection` + 多 STUN 服务器提取 ICE Candidate 比对 | B |
| 5.3 | **DNS 泄露检测** | 检查 DNS 解析器国家/ASN 与 HTTP 出口是否一致 | 随机子域 `<token>.dns.yourdomain.com` 请求自建微型权威 DNS 记录 Resolver IP | B + S |
| 5.4 | **HTTP 代理头泄露** | 检测透明代理暴露真实 IP | 服务端检查 `Via`、`Forwarded`、`X-Forwarded-For` 多跳链、`Proxy-Connection` | S |
| 5.5 | **伪装一致性体检** | 检测环境穿帮（如美国 IP 却是 `Asia/Shanghai` 时区或 `zh-CN` 语言） | 交叉比对 GeoIP 推断时区/国家语言与浏览器 `Intl` / `navigator.languages` | B + S |

### 维度 6：协议层与浏览器指纹（Protocol & Browser Fingerprint）

| 编号 | 探测点 | 说明 | 实现方式 | 执行侧 |
| :--- | :--- | :--- | :--- | :---: |
| 6.1 | **TLS 指纹（JA3 / JA4）** | 识别真实浏览器 vs 代理/脚本特征 | 前置反向代理/Go TLS 网关提取 ClientHello 透传给后端 | S（网关层） |
| 6.2 | **TCP/IP 被动指纹（可选）** | 识别 OS/MTU/TTL 与 UA 矛盾（如 macOS UA + Linux TTL） | 网关侧旁路抓包（p0f / eBPF） | S（可选） |
| 6.3 | **浏览器软硬件指纹** | Canvas Hash、WebGL Vendor/Renderer、AudioContext Hash、CPU/内存/屏幕/字体、WebDriver 自动化标记 | 浏览器端只读采集并计算稳定短 Hash | B |

### 维度 7：邮件服务与端口探测（VPS 探针扩展）

| 编号 | 探测点 | 说明 | 实现方式 | 执行侧 |
| :--- | :--- | :--- | :--- | :---: |
| 7.1 | **TCP 25 端口出站** | 检测服务器是否屏蔽发信端口 | 探针向常见邮局 MX 发起 25 端口 TCP 连接测试 | A |
| 7.2 | **主流邮局连通性** | Gmail、Outlook、Yahoo、Apple、QQ、163 等 SMTP `220` 响应检测 | 探针本地发起轻量 SMTP 握手并上报 | A |

### 1.3 非功能需求（NFR）

- **极致轻量**：单台 **1 vCPU / 512MB~1GB RAM** 廉价 VPS 即可稳定运行，应用进程常驻内存 **< 60MB**。
- **低成本零强依赖**：不买任何付费 API Key 时必须仍能输出完整的基础信息、原生 IP 判定、免费源 ISP/风险评估、实时 DNSBL 黑名单与全套浏览器隐私检测；填入商业 API Key 后自动升级对应数据源。
- **响应速度**：
  - 缓存命中：< 50ms 返回；
  - 冷启动并发聚合：单源严格 3.5s 超时 + 故障隔离（`Promise.allSettled` / goroutine context），单源宕机不阻塞整体报告；
  - 单飞去重（Singleflight）：同一 IP 并发查询只消耗 1 次外部 API 额度。
- **安全与防滥用**：
  - 严防 SSRF：禁止对内网/回环/保留段（`10/8`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `::1`, `fc00::/7`）发起外部或主动探测；
  - 内存令牌桶限流（防刷接口打爆第三方 API 额度）；
  - 探针上报 JSON 严格 Schema 校验与大小限制（≤ 32KB），定期自动清理过期历史报告。

---

## 三、轻量化自建技术架构与定稿技术栈（全栈 TypeScript + Bun）

> **最终定稿栈**：**Bun Workspaces（包管理）+ 100% TypeScript 全栈 + Fastify v5（后端）+ React 19 / Vite / Tailwind CSS v4 / TanStack Router & Query（前端）**。

### 3.1 总体架构图

```mermaid
flowchart TB
    subgraph Client["客户端 / 目标节点"]
        Browser["访客浏览器 (React 19 + Vite SPA)\nWebRTC · 指纹 · 一致性 · 分流请求 · SSE 实时渲染"]
        Agent["目标 VPS 一键探针 (Bash/curl)\n精准流媒体/AI解锁 · 25端口探测"]
    end

    subgraph Edge["边缘与网络层（单台 VPS 即可承载）"]
        RP["Caddy 2 反向代理\n自动 HTTPS · HTTP/2 & HTTP/3 · 透传真实 IP & JA4"]
        Dual["双栈回显域名\nv4.domain (仅A) / v6.domain (仅AAAA)"]
        DNS["同进程微型权威 DNS (可选 UDP:53)\n*.dns.domain 捕获 Resolver IP"]
    end

    subgraph Core["轻量化单体服务（Fastify v5 + Node.js 22+ LTS）"]
        Static["@fastify/static 托管 Vite dist/ 纯静态产物"]
        Router["Fastify v5 REST & SSE 路由\nZod 校验 · 限流 · SSRF 防护"]
        Agg["并发聚合引擎\nPromise.allSettled · 超时隔离 · Singleflight 单飞去重"]
        Engine["原生 IP 判定 & 纯净度加权引擎"]
        Cache["内嵌缓存与持久化\nnode:sqlite (WAL) + lru-cache"]
    end

    subgraph Sources["分级数据源（免费兜底 + 按需插件）"]
        L0["L0 零成本本地/协议层\nGeoLite2 MMDB · RIR RDAP · 20+ DNSBL · rDNS"]
        L1["L1 免费公共 API 层\nipapi.is · IPinfo Lite · ipwho.is · DB-IP"]
        L2["L2 可选 Key 商业情报层\nAbuseIPDB · IP2Location · ipdata · Ipregistry · Scamalytics"]
    end

    Browser --> RP
    Browser --> Dual
    Browser --> DNS
    Agent -->|"POST /api/reports"| RP
    RP --> Static
    RP --> Router
    DNS -->|"写入 Token -> Resolver IP"| Cache
    Router --> Agg
    Agg --> L0
    Agg --> L1
    Agg --> L2
    Agg --> Engine
    Engine --> Cache
```

### 3.2 定稿技术栈清单（全栈 TypeScript）

| 层级 | 定稿选型 | 选型理由 |
| :--- | :--- | :--- |
| **包管理与工作区** | **Bun（`bun install` + Bun Workspaces）** | 极速依赖安装、原生支持 TS 脚本与 Monorepo Workspace，开发体验最佳 |
| **开发语言** | **100% TypeScript（Strict Mode）** | 前后端通过 `packages/shared` 共享 TypeBox JSON Schema 与完整接口类型，杜绝字段漂移 |
| **后端运行时** | **Node.js 22+ LTS**（生产稳定） | 与 Fastify v5 兼容性 100%，原生支持 `node:sqlite`、`node:dns`、`fetch`/`undici`，零 C++ 原生编译依赖 |
| **后端框架** | **Fastify v5** + `@fastify/type-provider-typebox` | Node 生态性能标杆，吃满原生 **AJV 校验 + `fast-json-stringify` 极速序列化**；搭配 `@fastify/static`、`@fastify/rate-limit`、`@fastify/cors`、`@fastify/helmet` |
| **实时推送** | **SSE（Server-Sent Events）** | 快源（GeoIP/RDAP < 100ms）先返回，慢源（DNSBL / 第三方风控 API）流式补齐，无需引入 WebSocket 复杂度 |
| **缓存与存储** | **`lru-cache`（内置 Singleflight）+ `node:sqlite`（WAL）** | 零 Redis、零外部 DB；Geo/RDAP 缓 24h、风险分缓 6h、DNSBL 缓 30m；VPS 报告持久化自动滚动清理 |
| **本地 IP 与 DNS** | **`maxmind`**（读免费 GeoLite2 `.mmdb`）+ **`node:dns`**（实时 UDP DNSBL）+ 可选 **`node:dgram` + `dns-packet`**（同进程 UDP:53 DNS 泄露检测） | 不买商业 Key 也能跑出完整基础信息、原生 IP、实时黑名单与自建 DNS 泄露检测 |
| **前端框架** | **React 19 + Vite + TypeScript**（纯静态 SPA 打包） | 零服务端 SSR 开销，打包体积极小，组件化维护 40+ 异步探测卡片清晰高效 |
| **前端路由与数据层** | **TanStack Router + TanStack Query** | 端到端路由与 URL Search Params 类型安全（如 `/ip/$addr`、`/r/$id`、`?tab=leak`），与数据预加载/缓存无缝协同 |
| **前端样式** | **Tailwind CSS v4** | 零运行时开销、按需生成极简 CSS |
| **VPS 一键探针** | **POSIX Shell / Bash + `curl`**（由 Fastify `GET /agent.sh` 动态渲染上报地址） | 零依赖兼容主流 Linux 发行版，解决浏览器 CORS 限制，实现精准流媒体/AI 解锁与 25 端口检测 |
| **容器与网关** | **多阶段 Docker（Bun 构建 -> `node:22-alpine` 运行）+ Caddy 2** | 避开 512MB VPS 构建 Vite OOM 问题；线上单容器常驻内存 **~50–80MB**，Caddy 5 行配置搞定自动 HTTPS |

### 3.3 Monorepo 目录规划

```text
ip-lens/
├── package.json                  # Bun Workspaces 根配置与统一脚本
├── tsconfig.base.json            # 全栈严格 TS 公共配置
├── .env.example                  # 可选多源 API Key 与限流/缓存配置
├── Dockerfile                    # 多阶段构建（bun build -> node:22-alpine 精简运行时）
├── docker-compose.yml            # 一键自建编排（含 SQLite 数据卷）
├── Caddyfile.example             # 自动 HTTPS 反向代理模板
├── packages/
│   └── shared/                   # 共享 Zod Schema 与全栈 TypeScript 类型
│       └── src/
│           ├── schemas.ts        # ProbeReport / IspMatrix / RiskItem / UnlockItem / AgentPayload
│           └── scoring.ts        # 纯净度与风险等级标准化工具（前后端通用）
└── apps/
    ├── server/                   # Fastify v5 + TypeScript 后端服务
    │   └── src/
    │       ├── index.ts          # 启动入口、插件注册、优雅退出
    │       ├── config.ts         # 环境变量校验（Zod）
    │       ├── db/               # node:sqlite 持久化 + lru-cache Singleflight
    │       ├── routes/           # /api/probe, /api/probe/stream (SSE), /api/reports, /api/echo, /agent.sh
    │       └── probes/           # rdap / dnsbl / providers(6+源) / scorer / unlock / dns-leak-udp / agent-script
    └── web/                      # React 19 + Vite + TanStack Router + Tailwind v4
        └── src/
            ├── routes/           # TanStack 文件路由：/ (自检), /ip/$addr (查询), /r/$id (报告分享)
            ├── probes/           # 浏览器端探测：WebRTC STUN / 指纹 / 时区语言一致性 / 分流与延迟
            ├── hooks/            # TanStack Query + SSE 流式订阅封装
            └── components/       # 探测结果渲染组件
```

### 3.4 数据源成本与分级降级架构

为保证自建零月费也能跑出高质量报告，后端采用 **3 级数据源插件架构**：

| 层级 | 数据源 | 费用 | 作用 |
| :--- | :--- | :--- | :--- |
| **L0 零成本基座（必选）** | MaxMind GeoLite2（ASN/City `.mmdb` 自动更新）+ RIR RDAP + 20+ DNSBL + rDNS | **永久免费** | 保障基础信息、ASN、原生/广播 IP 判定、实时黑名单扫描永不挂断 |
| **L1 免费公共 API（默认开启）** | IPinfo Lite / ipapi.is 免费额度 / ipwho.is / DB-IP 免费接口 | **免费** | 补全多源归属地对比、基础 ISP 使用/公司类型、初步风险评分 |
| **L2 可选商业/注册免费 Key（热插拔）** | AbuseIPDB、IP2Location.io、ipdata、Ipregistry、Scamalytics | **均有免费额度**（日 1k~1.5k 次，配合 6h 缓存足够个人/中小站点免费使用） | 在 `.env` 填入 Key 即刻点亮全矩阵多源 ISP 类型与 5 大风险进度条 |

### 3.5 自建域名规划（完整启用泄露与双栈探测）

若仅使用单域名也可运行基础功能；配齐以下 DNS 记录可解锁 100% 全量探测：

| 子域名 | 记录类型 | 用途 |
| :--- | :--- | :--- |
| `ip.yourdomain.com` | `A` + `AAAA` | 主站入口与 API |
| `v4.yourdomain.com` | 仅 `A` | 强制测出访客 IPv4 出口 |
| `v6.yourdomain.com` | 仅 `AAAA` | 强制测出访客 IPv6 出口 |
| `ns-dns.yourdomain.com` + `dns.yourdomain.com` | `A` + `NS` | 指向本机 UDP:53，实现 100% 自主可控的 DNS 泄露检测 |
| （可选）`cn.yourdomain.com` / `cf.yourdomain.com` | 直连 / CF 代理 | 实现 IPPure 风格多路分流出口对比 |

---

## 四、分阶段执行路线（准备就绪）

确认方案后，将按以下 4 个阶段落地项目（存放于 `/Users/szevasz/.gemini/antigravity/scratch/ip-lens`）：

1. **阶段 1 — Bun + TS Monorepo 初始化**：搭建 `packages/shared`、`apps/server`、`apps/web` 与统一 TS / Vite / TanStack Router / Fastify v5 配置并安装依赖。
2. **阶段 2 — Fastify 后端全量探测引擎**：实现 SSRF 防护、限流、LRU Singleflight 缓存、`node:sqlite` 报告存储、RDAP 原生 IP、20+ 并发 DNSBL、多源 ISP/风险适配器、纯净度加权模型、SSE 流式接口与 `/agent.sh` 动态探针脚本。
3. **阶段 3 — React 前端核心探测与页面实现**：实现 TanStack Router 路由（`/`、`/ip/$addr`、`/r/$id`）、浏览器端 WebRTC/指纹/一致性/延迟探测、SSE 增量展示及 VPS 报告分享卡片。
4. **阶段 4 — 自动化测试与轻量化部署交付**：编写后端接口与评分单元测试、生产构建验证（`vite build` + Fastify 静态托管），交付多阶段 `Dockerfile`、`docker-compose.yml` 与 `Caddyfile.example`。
