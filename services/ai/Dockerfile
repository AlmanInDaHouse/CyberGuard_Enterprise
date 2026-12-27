# CyberGuard's AI analyst (SPEC-039 §Operational §12; the image of SPEC-023 §Data contracts §2):
# one image with three commands, the reader (`ai`), the sender (`ai-out`) and the one-shot
# (`ai-migrate`), which the compose names. Multi-stage; Node 22 LTS alpine, pinned by digest.
# Mirrors services/api/Dockerfile. The final stage copies a pruned root filesystem into an image of
# its own (SPEC-029 §Data contracts §4 and its Amendment 2026-12-05).
#
# BUILD CONTEXT = repo ROOT (see deploy-ci.yml). The
# pnpm workspace lockfile (pnpm-lock.yaml), the workspace manifest (pnpm-workspace.yaml)
# and LICENSE/NOTICE live at the repo root, OUTSIDE services/ai, so a services/ai-scoped
# context cannot reach them.

# The runtime's root filesystem: the pinned base without the packages its process and health
# check do not use, nor npm, npx, Yarn and Corepack (SPEC-029 §4, its Amendment 2026-12-05,
# points 1 and 2). The packages kept are apk's world, so that the removal takes no other, and
# the build fails unless exactly they remain.
FROM node:22.23.4-alpine3.24@sha256:fe4f6d74e20370acb04ad889077d14d0f64a9c8ea6a42bc60cddf1e844699914 AS root
RUN printf '%s\n' alpine-baselayout alpine-baselayout-data alpine-keys alpine-release busybox busybox-binsh ca-certificates-bundle libgcc libstdc++ musl > /etc/apk/world \
 && apk del --no-network --purge apk-tools libapk scanelf ssl_client musl-utils libatomic libcrypto3 libssl3 zlib \
 && rm -rf /usr/local/lib/node_modules /opt/yarn-v1.22.22 /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/yarn /usr/local/bin/yarnpkg /usr/local/bin/corepack \
 && test "$(sed -n 's/^P://p' /lib/apk/db/installed | sort | tr '\n' ' ')" = "$(tr '\n' ' ' < /etc/apk/world)" \
 && mkdir -p /app

FROM node:22.23.4-alpine3.24@sha256:fe4f6d74e20370acb04ad889077d14d0f64a9c8ea6a42bc60cddf1e844699914 AS build
WORKDIR /repo
RUN corepack enable
# Resolve the ai package's dependency closure from the workspace lockfile.
COPY pnpm-workspace.yaml package.json pnpm-lock.yaml ./
COPY services/ai/package.json services/ai/package.json
RUN pnpm install --frozen-lockfile --filter @cyberguard/ai...
# Build, then extract a self-contained deployable (package + flattened prod deps)
# so the runtime stage carries a plain node_modules instead of workspace symlinks.
COPY services/ai services/ai
RUN pnpm --filter @cyberguard/ai run build \
 && pnpm --filter @cyberguard/ai deploy --legacy --prod /deploy
# This version's evaluation, when the repository has one: with none the image is built all the same
# and its AI does not run (SPEC-039 §Operational §13).
RUN mkdir /record \
 && if [ -f services/ai/evaluation.json ]; then cp services/ai/evaluation.json /record/; fi
# The image's third-party notices (SPEC-023 Amendment 2026-10-26, item 2), from the
# packages it ships, then the operating-system packages of the root it copies (SPEC-029 §3).
COPY .github/scripts/third-party-notices.mjs .github/scripts/os-packages.mjs /notices/
COPY .github/scripts/licence-texts /notices/licence-texts
COPY --from=root /lib/apk/db/installed /notices/apk-installed
ARG CG_VERSION=dev
RUN node /notices/third-party-notices.mjs --image ai \
      --base "node:22.23.4-alpine3.24@sha256:fe4f6d74e20370acb04ad889077d14d0f64a9c8ea6a42bc60cddf1e844699914" \
      --base-software "Node.js and the Alpine Linux packages" \
      --modules /deploy/node_modules --out /notices/THIRD-PARTY-NOTICES \
 && node /notices/os-packages.mjs --installed /notices/apk-installed --version "$CG_VERSION" >> /notices/THIRD-PARTY-NOTICES

FROM scratch AS runtime
COPY --from=root / /
ARG CG_VERSION=dev
# A build that names no revision, a local one, is labelled unknown and its documentation
# points at main's (debt #132); the release and deploy-ci name the commit.
ARG CG_REVISION
LABEL org.opencontainers.image.source="https://github.com/AlmanInDaHouse/CyberGuard_Enterprise" \
      org.opencontainers.image.revision="${CG_REVISION:-unknown}" \
      org.opencontainers.image.version="${CG_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="CyberGuard ai" \
      org.opencontainers.image.description="CyberGuard's AI analyst: the reader that marks each new event and the sender that asks a hosted model." \
      org.opencontainers.image.url="https://github.com/AlmanInDaHouse/CyberGuard_Enterprise" \
      org.opencontainers.image.documentation="https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/tree/${CG_REVISION:-main}/docs/operations" \
      org.opencontainers.image.vendor="The CyberGuard Authors"
# What the base image set and the image needs (SPEC-029 §4): its PATH and Node's version; its
# entry point, below.
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    NODE_VERSION=22.23.4
WORKDIR /app
ENV NODE_ENV=production
# Owned by root and not writable by the process (uid 1000).
COPY --from=build /deploy/package.json ./package.json
COPY --from=build /deploy/node_modules ./node_modules
# dist comes straight from tsc's flat output (tsconfig.build.json,
# rootDir=src). /deploy supplies only package.json + prod node_modules,
# so what code ships never depends on which files pnpm deploy selects.
COPY --from=build /repo/services/ai/dist ./dist
# What the code reads beside dist: the questions, and the record's one place, /app/evaluation.json.
COPY services/ai/questions ./questions
COPY --from=build /record/ ./
COPY LICENSE NOTICE /usr/share/doc/cyberguard/
COPY --from=build /notices/THIRD-PARTY-NOTICES /usr/share/doc/cyberguard/
USER node
# No port is exposed: the sender's is for the reader alone, on ai-link. The check is the reader's, on
# its own loopback; the compose gives the sender its own and the one-shot none.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s --retries=3 \
  CMD ["node", "-e", "require('http').get({host:'127.0.0.1',port:8082,path:'/health',timeout:4000},(r)=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"]
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["node", "dist/reader/index.js"]
