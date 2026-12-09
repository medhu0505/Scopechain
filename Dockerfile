# syntax=docker/dockerfile:1

FROM node:24-bookworm-slim AS backend-builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json policy.yaml ./
COPY src ./src
COPY examples ./examples
RUN npm run build

FROM node:24-bookworm-slim AS ui-builder
WORKDIR /app/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui ./
RUN npm run build

FROM node:24-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000

COPY --from=backend-builder --chown=node:node /app/package.json /app/package-lock.json ./
COPY --from=backend-builder --chown=node:node /app/node_modules ./node_modules
COPY --from=backend-builder --chown=node:node /app/dist ./dist
COPY --from=backend-builder --chown=node:node /app/src ./src
COPY --from=backend-builder --chown=node:node /app/examples ./examples
COPY --from=backend-builder --chown=node:node /app/policy.yaml ./policy.yaml
COPY --from=ui-builder --chown=node:node /app/ui/dist ./ui/dist

USER node
EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3000/health').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

CMD ["npm", "run", "dev"]
