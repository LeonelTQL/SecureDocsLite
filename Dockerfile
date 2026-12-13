FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src/ ./src/
RUN npm run build && npm prune --omit=dev

FROM node:24-bookworm-slim
ENV NODE_ENV=production \
    SECUREDOCS_DATA_DIR=/app/instance \
    SECUREDOCS_BIND=0.0.0.0
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --no-create-home -u 999 -o -g node securedocs \
    && install -d -m 0700 -o securedocs -g node /app/instance
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY migrations/ ./migrations/
COPY views/ ./views/
COPY static/ ./static/
USER securedocs
EXPOSE 8443
CMD ["node", "dist/main.js"]