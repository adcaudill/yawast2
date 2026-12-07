FROM node:22-slim
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund express@4.21.2
COPY app.js .
CMD ["node", "app.js"]
