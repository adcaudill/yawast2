FROM node:20-alpine
ARG KOA
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund koa@${KOA}
COPY app.js ./
CMD ["node", "app.js"]
