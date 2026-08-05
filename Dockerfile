# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1 — build: install devDependencies and compile TypeScript to dist/.
# ---------------------------------------------------------------------------
FROM node:25-alpine AS build
WORKDIR /app

# Install with a clean, reproducible tree (uses package-lock.json).
COPY package.json package-lock.json ./
RUN npm ci

# Compile.
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build

# ---------------------------------------------------------------------------
# Stage 2 — runtime: node + compiled output only. No dependencies are needed
# at runtime (the server uses only the Node standard library), so we ship a
# tiny image with no node_modules.
# ---------------------------------------------------------------------------
FROM node:25-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app

# package.json carries "type": "module", which Node needs to load dist/*.js.
COPY package.json ./
COPY --from=build /app/dist ./dist
# Default ruleset; override by mounting your own at /app/config/rules.json.
COPY config ./config

# Drop privileges: the official image ships a non-root "node" user.
USER node

EXPOSE 8000

# Liveness check using Node's built-in fetch (no curl/wget needed).
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8000)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "dist/index.js"]
