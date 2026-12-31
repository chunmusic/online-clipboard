# syntax=docker/dockerfile:1.7

# Stage 1: Build Vue 3 production frontend bundle
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci --no-audit --no-fund

COPY backend ./backend
COPY frontend ./frontend
RUN npm run build

# Stage 2: Minimal hardened Node.js runtime (no devDependencies, non-root user)
FROM node:22-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000 \
    DB_PATH=/data/online-clipboard.sqlite \
    TRUST_PROXY=1 \
    ENABLE_HSTS=1

# Prepare writable SQLite data directory owned by non-root `node` user
RUN mkdir -p /data && chown -R node:node /data /app

COPY --chown=node:node package.json ./
COPY --chown=node:node backend ./backend
COPY --from=builder --chown=node:node /app/dist ./dist

USER node
EXPOSE 3000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "backend/server.js"]
