# SentinelForge Web (Next.js + XR Blocks Spatial Console)
# Build from repo root: docker build -f apps/web/Dockerfile -t sentinelforge/web .
FROM node:22-slim AS builder
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/web/package.json apps/web/
RUN npm install --no-audit --no-fund
COPY apps/web apps/web
RUN node apps/web/scripts/check-deps.js && npm --prefix apps/web run build

FROM node:22-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/apps/web/.next ./apps/web/.next
COPY --from=builder /app/apps/web/package.json ./apps/web/package.json
USER node
EXPOSE 3005
CMD ["npm", "--prefix", "apps/web", "run", "start"]
