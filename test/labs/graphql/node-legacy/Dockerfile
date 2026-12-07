FROM node:22-slim
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund express@4 express-graphql@0.12.0 graphql@15
COPY schema.graphql server.js ./
CMD ["node", "server.js"]
