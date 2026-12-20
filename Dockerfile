# Shadow AI Monitor collector.
#
# Zero runtime dependencies, so the image is just Node plus these files —
# no npm install step, nothing to audit beyond the source you can read.
FROM node:22-slim

WORKDIR /app
COPY package.json server.js store.js validate.js ocsf.js alerts.js ./
COPY public ./public

# The SQLite file lives on a volume so events survive container upgrades.
ENV NODE_ENV=production \
    SAM_DB=/data/collector.db \
    SAM_PORT=8787
RUN mkdir -p /data && chown node:node /data
VOLUME /data

USER node
EXPOSE 8787

# Readiness that actually exercises the process (not just an open port).
HEALTHCHECK --interval=30s --timeout=3s \
  CMD node -e "fetch('http://127.0.0.1:8787/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.js"]
