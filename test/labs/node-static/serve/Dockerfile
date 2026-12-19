# zeit's serve, the command-line static server, serving a directory.
FROM node:8-alpine
ARG SERVE
WORKDIR /app
RUN npm install -g --no-audit serve@$SERVE
COPY public ./public
CMD ["serve", "-p", "3000", "public"]
