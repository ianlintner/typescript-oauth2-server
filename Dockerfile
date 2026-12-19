# syntax=docker/dockerfile:1

# Multi-arch OCI index digest (linux/amd64 + linux/arm64) for node:24-bookworm-slim.
# Verified from registry-1.docker.io library/node manifest list.
ARG NODE_IMAGE=node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8

FROM ${NODE_IMAGE} AS builder
WORKDIR /build
RUN corepack enable && corepack prepare pnpm@10.29.3 --activate
COPY package.json pnpm-lock.yaml tsconfig.json tsconfig.build.json LICENSE ./
RUN pnpm install --frozen-lockfile
COPY src/ src/
RUN pnpm run build
# Prune to production-only dependencies; no tsx/typescript/eslint in the runtime.
RUN mkdir -p /prod && cp package.json pnpm-lock.yaml /prod/ \
    && cd /prod && pnpm install --prod --frozen-lockfile --ignore-scripts

FROM ${NODE_IMAGE} AS runtime
LABEL org.opencontainers.image.source="https://github.com/ianlintner/typescript-oauth2-server" \
      org.opencontainers.image.revision="T-REL.3" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.licenses="MIT"
ENV NODE_ENV=production \
    OAUTH2_ENV=production \
    OAUTH2_HOST=0.0.0.0 \
    OAUTH2_PORT=8080 \
    OAUTH2_DATABASE_PATH=/app/data/oauth2.db
WORKDIR /app
COPY --from=builder /build/dist/ ./dist/
COPY --from=builder /build/package.json ./package.json
COPY --from=builder /build/LICENSE ./LICENSE
COPY --from=builder /prod/node_modules/ ./node_modules/
RUN mkdir -p /app/data && chown -R node:node /app/data
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 CMD node -e "fetch('http://127.0.0.1:8080/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
USER node
CMD ["node", "dist/main.js"]
