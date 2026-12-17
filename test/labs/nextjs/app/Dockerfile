# A minimal Next.js app (App Router) whose middleware sends visitors
# without a session cookie to /login, at the Next.js release NEXT.
FROM node:22-slim
ARG NEXT=15.2.2
WORKDIR /app
RUN npm init -y >/dev/null && npm i -s next@$NEXT react@19 react-dom@19 >/dev/null 2>&1
COPY . .
RUN npx next build >/dev/null
ENV NODE_ENV=production
CMD ["npx", "next", "start", "-p", "3000"]
