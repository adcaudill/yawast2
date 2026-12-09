FROM node:22-alpine
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund express@4.21.2 ejs@3.1.10 >/dev/null
COPY . .
CMD ["node", "app.js"]
