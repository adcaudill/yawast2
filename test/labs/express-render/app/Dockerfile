# Express 4 with EJS and Pug at the releases given.
FROM node:18-slim
ARG EJS=3.1.6
ARG PUG=3.0.0
# pug-code-gen holds the flaw (and its fix, 3.0.2): pinned beside Pug, as an
# install from before the fix had it.
ARG PUG_CODE_GEN=3.0.1
WORKDIR /app
RUN npm init -y >/dev/null && npm install --no-audit --no-fund express@4.18.2 "ejs@${EJS}" "pug@${PUG}" "pug-code-gen@${PUG_CODE_GEN}" >/dev/null
COPY app.js ./
COPY views ./views
CMD ["node", "app.js"]
