# Certificate issuer (PLAN F0.4, SPEC B-6, B-9, K6): Let's Encrypt via DNS-01 on Cloudflare.
# Build context: repository root. The only container that ever sees the DNS token.
# v5.10.0: newest release older than 7 days (minimumReleaseAge policy, B-7).
FROM certbot/dns-cloudflare:v5.10.0@sha256:6d5e1e84f687ce81786c97cbeccb9dda94d86bbb29a81dbb85527bd68008d77d
# Same uid as nginx in the proxy image (101): certbot writes the private key 0600 and the
# proxy, running as that uid, can still read it through the read-only certs volume.
# A named volume copies this ownership on first use, so certbot never needs root.
RUN mkdir -p /etc/letsencrypt /var/lib/letsencrypt /var/log/letsencrypt \
 && chown 101:101 /etc/letsencrypt /var/lib/letsencrypt /var/log/letsencrypt
COPY --chown=0:0 --chmod=0755 infra/certbot/entrypoint.sh /usr/local/bin/myfridge-certbot
USER 101:101
ENTRYPOINT ["/usr/local/bin/myfridge-certbot"]
