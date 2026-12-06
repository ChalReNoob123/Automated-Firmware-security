# SentinelForge API — production container
# Build from repo root: docker build -f apps/api/Dockerfile -t sentinelforge/api .
FROM node:22-slim AS builder
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/api/package.json apps/api/
COPY apps/workers/package.json apps/workers/
COPY packages/graph-service/package.json packages/graph-service/
COPY packages/mcp-servers/package.json packages/mcp-servers/
COPY packages/db packages/db
RUN npm install --no-audit --no-fund
COPY apps/workers apps/workers
COPY packages/graph-service packages/graph-service
COPY packages/mcp-servers packages/mcp-servers
COPY apps/api apps/api
RUN npm --prefix apps/workers run build \
 && npm --prefix packages/graph-service run build \
 && npm --prefix packages/mcp-servers run build \
 && npm --prefix apps/api run build

FROM node:22-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/apps/workers/dist ./apps/workers/dist
COPY --from=builder /app/apps/workers/package.json ./apps/workers/package.json
COPY --from=builder /app/packages/graph-service/dist ./packages/graph-service/dist
COPY --from=builder /app/packages/graph-service/package.json ./packages/graph-service/package.json
COPY --from=builder /app/packages/mcp-servers/dist ./packages/mcp-servers/dist
COPY --from=builder /app/packages/mcp-servers/package.json ./packages/mcp-servers/package.json
COPY --from=builder /app/apps/api/dist ./apps/api/dist
COPY --from=builder /app/apps/api/package.json ./apps/api/package.json
COPY --from=builder /app/packages/db ./packages/db
USER node
EXPOSE 4000
CMD ["node", "apps/api/dist/index.js"]
