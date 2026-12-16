# Pure-FTPd (Alpine): FTP with AUTH TLS that takes any ALPN, as ProFTPD
# 1.3.8 also does.
FROM alpine:3.21
RUN apk add --no-cache pure-ftpd && mkdir -p /etc/ssl/private
CMD ["sh", "-c", "cat /pki/site.key /pki/site.pem > /etc/ssl/private/pure-ftpd.pem && exec pure-ftpd -Y 1 -E"]
