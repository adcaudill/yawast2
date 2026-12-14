# Dropbear, Alpine's current package, generating its keys on first use.
FROM alpine:3.21
RUN apk add --no-cache dropbear && mkdir -p /etc/dropbear
CMD ["dropbear", "-F", "-E", "-R", "-p", "22"]
