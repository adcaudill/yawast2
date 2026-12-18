# The official n8n image at the version given, with vulhub's first-start
# setup (MIT; docker-entrypoint.sh): an owner, and a form workflow with a
# file upload that responds with the file.
ARG N8N=1.121.0
FROM n8nio/n8n:${N8N}
USER root
RUN apk add --no-cache curl bash
COPY docker-entrypoint.sh /lab-entrypoint.sh
RUN chmod +x /lab-entrypoint.sh
USER node
ENV N8N_SECURE_COOKIE=false
EXPOSE 5678
ENTRYPOINT ["/lab-entrypoint.sh"]
