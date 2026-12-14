# Current OpenSSH, Alpine's defaults, public keys only.
FROM alpine:3.21
RUN apk add --no-cache openssh-server && ssh-keygen -A && \
    printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' >> /etc/ssh/sshd_config
CMD ["/usr/sbin/sshd", "-D", "-e"]
