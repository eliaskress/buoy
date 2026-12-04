FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/buoy
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit
COPY --chown=node:node src ./src
COPY --chown=node:node web ./web
USER node
ENV BUOY_CONTAINER=1
ENV BUOY_HOME=/home/node/.buoy
CMD ["node","src/server.mjs"]
