# vsftpd 3.0.5 (Alpine): refuses TLS whose ALPN isn't "ftp" (ALPACA's fix).
FROM alpine:3.21
RUN apk add --no-cache vsftpd
COPY vsftpd.conf /etc/vsftpd/vsftpd.conf
CMD ["vsftpd", "/etc/vsftpd/vsftpd.conf"]
