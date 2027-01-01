# ==============================================================
# NullSec Multi-Target Production Dockerfile
# Targets: server | agent | k8s-injector | k8s-operator
# ==============================================================

FROM node:26-alpine AS builder

WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.0.0 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml turbo.json tsconfig.base.json ./
COPY packages/crypto ./packages/crypto
COPY packages/core ./packages/core
COPY packages/keyring ./packages/keyring
COPY packages/sdk ./packages/sdk
COPY packages/server ./packages/server
COPY packages/agent ./packages/agent
COPY packages/k8s-injector ./packages/k8s-injector
COPY packages/k8s-operator ./packages/k8s-operator

RUN pnpm install --frozen-lockfile
RUN pnpm turbo run build --filter=@nsec/server --filter=@nsec/agent --filter=@nsec/k8s-injector --filter=@nsec/k8s-operator

# --------------------------------------------------------------
# Target: server
# --------------------------------------------------------------
FROM node:26-alpine AS server
WORKDIR /app
ENV NODE_ENV=production PORT=4000 HOST=0.0.0.0 DATABASE_PATH=/data/nullsec.db
RUN mkdir -p /data && chown -R node:node /data /app
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/packages/crypto ./packages/crypto
COPY --from=builder --chown=node:node /app/packages/core ./packages/core
COPY --from=builder --chown=node:node /app/packages/server ./packages/server
USER node
EXPOSE 4000
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:4000/health || exit 1
CMD ["node", "packages/server/dist/index.js"]

# --------------------------------------------------------------
# Target: agent (init / sidecar daemon)
# --------------------------------------------------------------
FROM node:26-alpine AS agent
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/packages/crypto ./packages/crypto
COPY --from=builder --chown=node:node /app/packages/core ./packages/core
COPY --from=builder --chown=node:node /app/packages/agent ./packages/agent
USER 65532
ENTRYPOINT ["node", "packages/agent/dist/index.js"]

# --------------------------------------------------------------
# Target: k8s-injector (MutatingAdmissionWebhook + Key Broker)
# --------------------------------------------------------------
FROM node:26-alpine AS k8s-injector
WORKDIR /app
ENV NODE_ENV=production PORT=8443 HOST=0.0.0.0
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/packages/crypto ./packages/crypto
COPY --from=builder --chown=node:node /app/packages/core ./packages/core
COPY --from=builder --chown=node:node /app/packages/k8s-injector ./packages/k8s-injector
USER node
EXPOSE 8443
CMD ["node", "packages/k8s-injector/dist/index.js"]

# --------------------------------------------------------------
# Target: k8s-operator (NullSecSecret CRD reconciler)
# --------------------------------------------------------------
FROM node:26-alpine AS k8s-operator
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/packages/crypto ./packages/crypto
COPY --from=builder --chown=node:node /app/packages/core ./packages/core
COPY --from=builder --chown=node:node /app/packages/k8s-operator ./packages/k8s-operator
USER node
CMD ["node", "packages/k8s-operator/dist/index.js"]
