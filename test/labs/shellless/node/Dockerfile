# Express installed with npm on Chainguard's node image, copied onto
# node:latest-slim, which has no shell and no npm.
FROM cgr.dev/chainguard/node:latest AS build
WORKDIR /app
RUN npm init -y >/dev/null && npm install --omit=dev express@4.21.2 >/dev/null

FROM cgr.dev/chainguard/node:latest-slim
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY app.js .
ENTRYPOINT ["node", "app.js"]
