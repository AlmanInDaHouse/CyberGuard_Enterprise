# CyberGuard proxy (SPEC-023 §Data contracts §2, §Operational §5): Caddy in front of the
# dashboard, with the product's Caddyfile. Built into cyberguard-proxy; the published bundle
# leaves this directory out. The final stage copies a pruned root filesystem into an image of
# its own (SPEC-029 §Data contracts §4 and its Amendment 2026-12-05).
#
# BUILD CONTEXT = repo ROOT (see deploy-ci.yml), for LICENSE/NOTICE.

# The runtime's root filesystem: Caddy's pinned image without the packages its process and
# health check do not use (SPEC-029 §4, its Amendment 2026-12-05, point 1); its health check
# runs BusyBox. The packages kept are apk's world, so that the removal takes no other, and the
# build fails unless exactly they remain. Before libcap's tools go: Caddy's binary carries the
# file capability cap_net_bind_service, and a binary whose file capability lies outside the
# bounding set does not execute under cap_drop: [ALL]. The proxy listens on 8443 and 8080,
# which need none, so the capability is removed. /data and /config (Caddy's XDG directories:
# its internal CA, its configuration's autosave) are given to the proxy's user, so that new
# named volumes mounted there are writable by it. The uid is not 1000, which a host's first
# account usually has: the operator's TLS key, a host file, is given to it.
FROM caddy:2.11.7-alpine@sha256:eb4d35b7452d1ab6171fbdbe8d9275b2301dad6dad92115d91e19fb9b24d510f AS root
RUN setcap -r /usr/bin/caddy \
 && chown 10001:10001 /data /config \
 && printf '%s\n' alpine-baselayout alpine-baselayout-data alpine-keys alpine-release busybox busybox-binsh ca-certificates-bundle mailcap musl > /etc/apk/world \
 && apk del --no-network --purge apk-tools libapk scanelf ssl_client musl-utils curl libcurl libcap libcap-getcap libcap-setcap libcap-utils libcap2 ca-certificates brotli-libs c-ares libcrypto3 libidn2 libpsl libssl3 libunistring nghttp2-libs zlib zstd-libs \
 && test "$(sed -n 's/^P://p' /lib/apk/db/installed | sort | tr '\n' ' ')" = "$(tr '\n' ' ' < /etc/apk/world)"

# The image's THIRD-PARTY-NOTICES: the committed file, which names the Go modules Caddy's
# binary is built from with their texts, rendered by .github/scripts/proxy-notices.mjs from the
# texts committed under notices/ (SPEC-029 §Data contracts §3), then the operating-system
# packages of the root it copies. The build fetches nothing.
FROM node:22.23.4-alpine3.24@sha256:fe4f6d74e20370acb04ad889077d14d0f64a9c8ea6a42bc60cddf1e844699914 AS notices
COPY deploy/docker/proxy/THIRD-PARTY-NOTICES .github/scripts/os-packages.mjs /notices/
COPY --from=root /lib/apk/db/installed /notices/apk-installed
ARG CG_VERSION=dev
RUN node /notices/os-packages.mjs --installed /notices/apk-installed --version "$CG_VERSION" >> /notices/THIRD-PARTY-NOTICES

FROM scratch AS runtime
COPY --from=root / /
ARG CG_VERSION=dev
# A build that names no revision, a local one, is labelled unknown and its documentation
# points at main's (debt #132); the release and deploy-ci name the commit.
ARG CG_REVISION
# The labels of §Data contracts §2 (SPEC-023 Amendment 2026-10-26, item 1); a final stage FROM
# scratch inherits none of Caddy's image.
LABEL org.opencontainers.image.source="https://github.com/AlmanInDaHouse/CyberGuard_Enterprise" \
      org.opencontainers.image.revision="${CG_REVISION:-unknown}" \
      org.opencontainers.image.version="${CG_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="CyberGuard proxy" \
      org.opencontainers.image.description="CyberGuard's TLS proxy in front of its dashboard, built on Caddy." \
      org.opencontainers.image.url="https://github.com/AlmanInDaHouse/CyberGuard_Enterprise" \
      org.opencontainers.image.documentation="https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/tree/${CG_REVISION:-main}/docs/operations" \
      org.opencontainers.image.vendor="The CyberGuard Authors"
# What Caddy's image set and the proxy needs (SPEC-029 §4): its PATH, Caddy's version and XDG
# directories, its working directory. Its exposed ports are the proxy's own, below.
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    CADDY_VERSION=v2.11.7 \
    XDG_CONFIG_HOME=/config \
    XDG_DATA_HOME=/data
WORKDIR /srv
COPY deploy/docker/proxy/Caddyfile /etc/caddy/Caddyfile
COPY LICENSE NOTICE /usr/share/doc/cyberguard/
COPY --from=notices /notices/THIRD-PARTY-NOTICES /usr/share/doc/cyberguard/
USER 10001:10001
EXPOSE 8443 8080
# The redirect on 8080 for the dashboard's hostname, answered by the proxy alone.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=2s --retries=3 \
  CMD ["sh", "-c", "printf 'GET / HTTP/1.0\\r\\nHost: %s\\r\\n\\r\\n' \"$CG_DASHBOARD_HOSTNAME\" | nc -w 3 127.0.0.1 8080 | head -n 1 | grep -q '^HTTP/1\\.[01] 308 '"]
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
