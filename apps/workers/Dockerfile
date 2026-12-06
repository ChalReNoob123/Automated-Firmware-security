# SentinelForge workers — containerized pipeline (Module 2).
# Build minimal: docker build -f apps/workers/Dockerfile -t sentinelforge/workers .
# Build with native extractors + QEMU:
#   docker build --build-arg INSTALL_NATIVE_TOOLS=1 -f apps/workers/Dockerfile -t sentinelforge/workers .
FROM node:22-slim
ARG INSTALL_NATIVE_TOOLS=0
WORKDIR /app/apps/workers
COPY apps/workers/package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY apps/workers/tsconfig.json ./
COPY apps/workers/src ./src
RUN npm run build
RUN if [ "$INSTALL_NATIVE_TOOLS" = "1" ]; then \
      apt-get update && apt-get install -y --no-install-recommends binwalk squashfs-tools unzip qemu-system-arm qemu-system-x86 \
      && rm -rf /var/lib/apt/lists/*; \
    fi
USER node
CMD ["node", "dist/index.js"]
