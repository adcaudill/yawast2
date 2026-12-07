FROM node:8.11.4-slim
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit express@4.15.4 && node -e 'console.log("fresh", require("fresh/package.json").version)'
COPY app.js .
CMD ["node", "app.js"]
