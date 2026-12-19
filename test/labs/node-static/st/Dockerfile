FROM node:8-alpine
ARG ST
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit st@$ST
COPY app.js ./
COPY public ./public
CMD ["node", "app.js"]
