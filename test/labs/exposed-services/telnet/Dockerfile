FROM alpine:3.20
RUN apk add --no-cache busybox-extras
CMD ["telnetd", "-F", "-p", "23", "-l", "/bin/login"]
