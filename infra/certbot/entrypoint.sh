#!/bin/sh
# Issues and renews the certificate for $DOMAIN with DNS-01 on Cloudflare (PLAN F0.4).
# B-9 / K6: the token goes only to a credentials file on tmpfs (/tmp), readable by this user
# only. Never trace this script (set -x would print the token into the container log).
set -eu

: "${CLOUDFLARE_API_TOKEN:?set CLOUDFLARE_API_TOKEN in .env}"
: "${DOMAIN:?set DOMAIN in .env}"
: "${ACME_SERVER:?ACME_SERVER is empty}"

umask 077
credentials=/tmp/cloudflare.ini
printf 'dns_cloudflare_api_token = %s\n' "$CLOUDFLARE_API_TOKEN" > "$credentials"
# Keeps the token out of the environment of child processes (certbot, its plugins, sleep);
# they read the file. It does not hide it from this process's /proc/1/environ or from
# `docker inspect` (ADR 0003).
unset CLOUDFLARE_API_TOKEN

# PID 1 runs no default signal handlers: stop promptly on `docker stop`.
trap 'exit 0' TERM INT

cert=/etc/letsencrypt/live/myfridge/fullchain.pem
# Without a certificate the proxy cannot start, so retry soon (5, 10, 20 ... up to 60 min)
# instead of waiting the 12 h renewal cycle after a failed first issuance.
backoff=300

# Account e-mail is optional: without it Let's Encrypt sends no expiry notices, and the
# renewal loop plus `pnpm check:tls` do that job instead.
if [ -n "${ACME_EMAIL:-}" ]; then
  set -- --email "$ACME_EMAIL"
else
  set -- --register-unsafely-without-email
fi

while :; do
  # certonly + --keep-until-expiring: first run issues, later runs renew when due (< 30 days).
  # Fixed --cert-name, so the proxy always finds /certs/live/myfridge/.
  certbot certonly \
    --non-interactive --agree-tos "$@" \
    --server "$ACME_SERVER" \
    --authenticator dns-cloudflare \
    --dns-cloudflare-credentials /tmp/cloudflare.ini \
    --dns-cloudflare-propagation-seconds 30 \
    --cert-name myfridge \
    --domain "$DOMAIN" \
    --key-type ecdsa \
    --keep-until-expiring \
    || echo "certbot: attempt failed" >&2
  if [ -s "$cert" ]; then
    delay=43200
    backoff=300
  else
    delay=$backoff
    backoff=$((backoff * 2))
    [ "$backoff" -gt 3600 ] && backoff=3600
  fi
  echo "certbot: next attempt in $delay s" >&2
  # Background sleep + wait, so the TERM trap runs at once.
  sleep "$delay" &
  wait $!
done
