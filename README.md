# IP-Lens · 轻量化全维 IP 质量与网络环境探测平台

全栈 TypeScript（**Bun Workspaces + Fastify v5 + React 19 + Vite + Tailwind CSS v4 + TanStack Router & Query**）自建轻量化 IP 质量探测网站，整合 **DigVPS / IPQuality**、**IPPure** 与 **IPLark** 核心探测维度。

## 核心探测能力

- **基础信息与原生 IP 判定**：AS 编号/组织、RIR/RDAP 注册地 vs 多源 GeoIP 使用地自动比对（原生 IP / 广播 IP）、CIDR、rDNS。
- **多源 ISP 类型矩阵（使用 / 公司）**：AbuseIPDB、IP2Location、ipapi、ipdata、IPinfo、Ipregistry。
- **多源风险评分 & IPPure 风格纯净度**：AbuseIPDB、DB-IP、IP2Location、ipapi、Scamalytics + 16 组实时 UDP **DNSBL 黑名单扫描** + 透明加权纯净度评分。
- **服务解锁（双模式）**：
  - 网页端实时探测 9 大 AI/流媒体节点连通性与延迟；
  - **VPS 一键探针（`curl -sL <你的域名>/agent.sh | bash`）** 实测 ChatGPT、Claude、DisneyPlus、Gemini、Netflix、PrimeVideo、Reddit、TikTok、YouTube 精准解锁地区及 TCP 25 邮局连通性，并上报至 SQLite 生成永久分享短链 `/r/:id`。
- **隐私泄露与指纹**：浏览器端 WebRTC STUN 泄露、时区/语言一致性体检、Canvas/WebGL/Audio/硬件指纹、双栈/多路分流出口对比，以及可选的**同进程 UDP:53 权威 DNS 泄露检测**。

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

## Docker 一键自建部署

```bash
cp .env.example .env
docker compose up -d --build
```

搭配 `Caddyfile.example` 即可自动开启 HTTPS，单容器常驻内存约 **50–80MB**。
