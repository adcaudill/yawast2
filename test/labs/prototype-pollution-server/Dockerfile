FROM node:22-alpine
ARG EXPRESS
ARG LODASH
WORKDIR /app
RUN npm init -y >/dev/null && npm install --omit=dev express@${EXPRESS} lodash@${LODASH} cors@2.8.5 >/dev/null 2>&1
COPY app.js .
CMD ["node", "app.js"]
