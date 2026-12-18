# The lab's Express app on the Node.js image given.
ARG NODE=node:8.6.0
FROM ${NODE}
WORKDIR /app
COPY package.json ./
RUN npm install --no-audit --no-fund --loglevel=error
COPY app.js ./
COPY static ./static
CMD ["node", "app.js"]
