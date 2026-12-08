FROM node:22-slim
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund express@4 cookie-parser node-serialize@0.0.4
COPY app.js .
CMD ["node", "app.js"]
