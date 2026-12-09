FROM node:22-alpine
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund express@4.21.2 multer@2.0.2 >/dev/null
COPY . .
RUN mkdir -p public/uploads
CMD ["node", "app.js"]
