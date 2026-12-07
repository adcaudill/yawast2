FROM node:22-alpine
WORKDIR /app
RUN npm install --omit=dev express@4.21.2 cors@2.8.5
COPY app.js .
CMD ["node", "app.js"]
