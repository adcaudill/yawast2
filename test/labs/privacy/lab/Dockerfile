FROM node:22-slim
WORKDIR /lab
COPY package.json .
RUN npm install --no-audit --no-fund >/dev/null
COPY src src
COPY server.js sink.js ./
RUN npx esbuild src/*.js --bundle --minify --format=iife --outdir=public/js
CMD ["node", "server.js"]
