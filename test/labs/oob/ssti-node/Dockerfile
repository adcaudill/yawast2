FROM node:22-slim
WORKDIR /app
RUN npm init -y >/dev/null && npm install --omit=dev express@4 nunjucks@3 ejs@3 pug@3 >/dev/null
COPY app.js /app/app.js
CMD ["node", "app.js"]
