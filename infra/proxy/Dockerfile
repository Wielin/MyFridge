# TLS edge proxy (PLAN F0.4, ADR 0003). Build context: repository root.
# Same base as apps/web; runs as nginx (uid 101) on 8443, published as 443 on the host.
FROM nginxinc/nginx-unprivileged:1.28-alpine@sha256:7377697a821c131a924a7105fafbe7414db4e9fcc77a6f08f776f33f141ec3f8
COPY --chown=0:0 infra/proxy/proxy.conf /etc/nginx/conf.d/default.conf
USER 101:101
EXPOSE 8443
# Renewed certificates land on the certs volume; nginx picks them up on reload.
# certbot renews 30 days before expiry, so a 12 h reload cycle is plenty.
CMD ["sh", "-c", "while sleep 12h; do nginx -s reload; done & exec nginx -g 'daemon off;'"]
