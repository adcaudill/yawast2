FROM node:22-alpine
ARG EXPRESS
ARG LODASH
ARG EXTRA=""
WORKDIR /app
RUN npm init -y >/dev/null && npm install --omit=dev express@${EXPRESS} lodash@${LODASH} cors@2.8.5 ${EXTRA} >/dev/null 2>&1
COPY app.js .
CMD ["node", "app.js"]
