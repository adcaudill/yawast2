# The release's own build from nodejs.org (the node:4.2 images can't be
# pulled any more: their manifests use a removed format).
FROM debian:bookworm-slim
ARG NODE
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils \
    && curl -fsSL https://nodejs.org/dist/v$NODE/node-v$NODE-linux-x64.tar.xz | tar -xJ -C /usr/local --strip-components=1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN npm install --no-optional express@4.13.4
COPY app.js ./
CMD ["node", "app.js"]
