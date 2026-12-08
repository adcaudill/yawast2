FROM node:20-slim
WORKDIR /app
RUN npm init -y >/dev/null && npm install express@4.21.1 ldapjs@3.0.7 >/dev/null 2>&1
COPY app.js .
CMD ["node", "app.js"]
