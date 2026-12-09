FROM node:20-slim
WORKDIR /app
RUN npm install --no-audit --no-fund express@4.21.2
COPY app.js .
CMD ["node", "app.js"]
