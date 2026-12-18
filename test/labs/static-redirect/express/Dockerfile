FROM node:20-alpine
ARG SERVE_STATIC
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund serve-static@$SERVE_STATIC
COPY app.js ./
COPY public ./public
CMD ["node", "app.js"]
