FROM node:14-alpine
ARG FASTIFY_STATIC
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund fastify@3 fastify-static@$FASTIFY_STATIC
COPY app.js ./
COPY public ./public
CMD ["node", "app.js"]
