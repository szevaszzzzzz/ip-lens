# IP-Lens · 轻量化全维 IP 质量与网络环境探测平台

全栈 TypeScript（**Bun Workspaces + Fastify v5 + React 19 + Vite + Tailwind CSS v4 + TanStack Router & Query**）自建轻量化 IP 质量探测网站，整合 **DigVPS / IPQuality**、**IPPure** 与 **IPLark** 核心探测维度。

## 核心探测能力

- **基础信息与原生 IP 判定**：AS 编号/组织、RIR/RDAP 注册地 vs 多源 GeoIP 使用地自动比对（原生 IP / 广播 IP）、CIDR、rDNS。
- **多源 ISP 类型矩阵（使用 / 公司）**：AbuseIPDB、IP2Location、ipapi、ipdata、IPinfo、Ipregistry。
- **多源风险评分 & IPPure 风格纯净度**：AbuseIPDB、DB-IP、IP2Location、ipapi、Scamalytics + 16 组实时 UDP **DNSBL 黑名单扫描** + 透明加权纯净度评分。
- **服务解锁（双模式）**：
  - 网页端实时探测 9 大 AI/流媒体节点连通性与延迟；
  - **VPS 一键探针（`curl -sL <你的域名>/agent.sh | bash`）** 实测 ChatGPT、Claude、DisneyPlus、Gemini、Netflix、PrimeVideo、Reddit、TikTok、YouTube 精准解锁地区及 TCP 25 邮局连通性，并上报至 SQLite 生成永久分享短链 `/r/:id`。
- **本机环境**：同页展示 HTTP、WebRTC 和 Claude 两个域名的公网出口、DNS 解析器、时区与语言、浏览器指纹及 Cloudflare 边缘数据。

## 本地开发

```bash
# 1. 安装依赖
bun install

# 2. 复制环境变量（零 Key 也可直接启动运行）
cp .env.example .env

# 3. 并行启动 Fastify 后端 (:3080) 与 Vite 前端 (:5173)
bun run dev
```

## 生产构建与运行

```bash
# 一键构建前端静态产物 + Fastify 服务端单文件
bun run build

# 启动单体服务（Fastify 同时托管 API 与前端 dist/）
bun run start
```

### 可选 Cloudflare 检测

「人机流量比」按目标 ASN 查询 Cloudflare Radar 近 7 天观测到的 HTML 网页请求分布。创建带 `Account > Radar > Read` 权限的 API Token，将其注入服务端的 `CLOUDFLARE_RADAR_API_TOKEN`。Workers 使用 Secret 绑定。缺少 Token 或数据时，页面仍可打开 Radar 对应的 ASN 页面。

Workers 直接读取 Cloudflare 边缘数据。Fastify 经 Cloudflare 代理时读取站点自身的 Trace。自动化风险仅在 Workers 收到 Bot Score 时显示。

启用 Turnstile 时，配置托管小组件并将 `TURNSTILE_SITE_KEY`、`TURNSTILE_SECRET` 和 `TURNSTILE_HOSTNAMES` 注入运行环境。主机名以逗号分隔。Workers 的 `TURNSTILE_SECRET` 使用 Secret 绑定。验证结果仅用于本机报告。

## Docker 一键自建部署

```bash
cp .env.example .env
docker compose up -d --build
```

搭配 `Caddyfile.example` 即可自动开启 HTTPS，单容器常驻内存约 **50–80MB**。
