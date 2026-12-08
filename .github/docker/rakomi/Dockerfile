# Docker Hub rakomi/rakomi: the published `rakomi` CLI (npm) on Node.js 22, run as the unprivileged `node` user.
# Built by .github/workflows/registries.yml on a cli/v<version> release tag, after npm serves that version.
FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54

ARG RAKOMI_VERSION
RUN test -n "${RAKOMI_VERSION}" \
 && npm install --global --ignore-scripts --no-fund --no-audit "rakomi@${RAKOMI_VERSION}" \
 && npm cache clean --force \
 && rakomi --version

LABEL org.opencontainers.image.title="rakomi" \
      org.opencontainers.image.description="The Rakomi CLI" \
      org.opencontainers.image.url="https://rakomi.com" \
      org.opencontainers.image.source="https://github.com/rakomidev/rakomi-js" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${RAKOMI_VERSION}"

USER node
WORKDIR /home/node
ENTRYPOINT ["rakomi"]
CMD ["--help"]
