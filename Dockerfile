# Stage 1: Install & Build with Bun
FROM oven/bun:1.2-alpine AS builder
WORKDIR /app

COPY package.json bun.lock ./
COPY packages/shared/package.json packages/shared/
COPY apps/server/package.json apps/server/
COPY apps/web/package.json apps/web/

RUN bun install --frozen-lockfile

COPY tsconfig.base.json ./
COPY packages/shared packages/shared
COPY apps/server apps/server
COPY apps/web apps/web

RUN bun run build

# Stage 2: Minimal Node.js 22 LTS Runtime (~50-80MB RAM)
FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3080
ENV HOST=0.0.0.0

COPY --from=builder /app/package.json ./
COPY --from=builder /app/apps/server/package.json apps/server/
COPY --from=builder /app/apps/server/dist apps/server/dist
COPY --from=builder /app/apps/web/dist apps/web/dist
COPY --from=builder /app/node_modules node_modules
COPY --from=builder /app/apps/server/node_modules apps/server/node_modules

RUN mkdir -p /app/data
VOLUME ["/app/data"]

EXPOSE 3080 5353/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:3080/api/health || exit 1

CMD ["node", "apps/server/dist/server.mjs"]
