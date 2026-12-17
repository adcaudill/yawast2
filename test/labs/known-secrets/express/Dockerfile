FROM node:22-slim
WORKDIR /app
RUN npm init -y >/dev/null && npm i express@4.21.2 express-session@1.18.1 cookie-parser@1.4.7 cookie-session@2.1.0 >/dev/null
COPY app.js .
CMD ["node", "app.js"]
