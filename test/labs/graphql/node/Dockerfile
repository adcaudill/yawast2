FROM node:22-slim
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund @apollo/server@5 graphql@16 graphql-yoga@5 @graphql-yoga/plugin-csrf-prevention@3 express@4 \
 && npm ls --depth=0
COPY schema.graphql server.js ./
CMD ["node", "server.js"]
