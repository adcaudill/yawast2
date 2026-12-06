# A minimal Next.js app, built for production. Build args:
#   NEXT    Next.js version (16.0.6 and 15.5.6 are vulnerable; 16.0.7, 15.5.7 fixed)
#   ROUTER  app (App Router) or pages (Pages Router, which is not affected)
FROM node:22-alpine
ARG NEXT=16.0.6
ARG ROUTER=app
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /lab
COPY ${ROUTER}/ ./${ROUTER}/
RUN npm init -y >/dev/null \
 && npm install --no-audit --no-fund --loglevel=error next@${NEXT} react@19.2.0 react-dom@19.2.0 \
 && npx next build
EXPOSE 3000
CMD ["npx", "next", "start", "-H", "0.0.0.0", "-p", "3000"]
