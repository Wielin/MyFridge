# Web image (PLAN F0.3, F2.6): the built application + gateway for /api. Build context: repository
# root. Runs as nginx (uid 101), port 8080.

FROM node:24.16.0-bookworm-slim@sha256:2c87ef9bd3c6a3bd4b472b4bec2ce9d16354b0c574f736c476489d09f560a203 AS build
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
    CI=true
WORKDIR /repo
# pnpm version and SHA-512 come from "packageManager" in package.json.
COPY package.json ./
RUN corepack enable && corepack install

# Dependencies first (cached layer), under the supply-chain policy of pnpm-workspace.yaml.
COPY pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm fetch --frozen-lockfile

COPY . .
# The hashes for the Content Security Policy come from the very page that is served (ADR 0011).
RUN pnpm install --frozen-lockfile --offline \
 && pnpm --filter @myfridge/web build \
 && node apps/web/scripts/csp-hashes.ts apps/web/build/200.html > /csp-scripts.conf

FROM nginxinc/nginx-unprivileged:1.28-alpine@sha256:7377697a821c131a924a7105fafbe7414db4e9fcc77a6f08f776f33f141ec3f8
COPY --chown=0:0 infra/nginx/web.conf /etc/nginx/conf.d/default.conf
COPY --chown=0:0 --chmod=0755 infra/nginx/05-app-host.sh /docker-entrypoint.d/05-app-host.sh
COPY --from=build --chown=0:0 /csp-scripts.conf /etc/nginx/csp-scripts.conf
# Not into html/, which has pages of the nginx image.
COPY --from=build --chown=0:0 /repo/apps/web/build/ /usr/share/nginx/app/
USER 101:101
EXPOSE 8080
