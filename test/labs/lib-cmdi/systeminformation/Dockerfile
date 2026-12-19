FROM node:18-bookworm-slim
ARG SI
RUN apt-get update && apt-get install -y --no-install-recommends procps && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund express@4 systeminformation@${SI}
COPY app.js ./
CMD ["node", "app.js"]
