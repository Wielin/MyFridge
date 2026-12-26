# Web image (PLAN F0.3): static files + gateway for /api. Build context: repository root.
# Placeholder until the SvelteKit build arrives (F2.6). Runs as nginx (uid 101), port 8080.
FROM nginxinc/nginx-unprivileged:1.28-alpine@sha256:7377697a821c131a924a7105fafbe7414db4e9fcc77a6f08f776f33f141ec3f8
COPY --chown=0:0 infra/nginx/web.conf /etc/nginx/conf.d/default.conf
COPY --chown=0:0 --chmod=0755 infra/nginx/05-app-host.sh /docker-entrypoint.d/05-app-host.sh
COPY --chown=0:0 apps/web/public/ /usr/share/nginx/html/
USER 101:101
EXPOSE 8080
