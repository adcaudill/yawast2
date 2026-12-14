# OpenSSH built from source on Alpine (musl, no PAM): VERSION 10.6p1 is
# open to CVE-2026-123158 (sshole), 10.6p2 isn't. The alpine account's
# password field is "*", as in Alpine's tiny-cloud images; lab has a
# SHA-512 password (made up), the hash the flaw borrows a salt from.
FROM alpine:3.21 AS build
ARG VERSION=10.6p1
RUN apk add --no-cache build-base openssl-dev zlib-dev linux-headers curl
WORKDIR /src
RUN curl -fsSL https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${VERSION}.tar.gz | tar xz
WORKDIR /src/openssh-${VERSION}
RUN ./configure --prefix=/opt/ssh --sysconfdir=/opt/ssh/etc --with-privsep-path=/var/empty >/dev/null && \
    make -j"$(nproc)" >/dev/null && make install-nokeys >/dev/null

FROM alpine:3.21
RUN apk add --no-cache libcrypto3 zlib && mkdir -p /var/empty && \
    adduser -D -s /bin/sh alpine && sed -i 's/^alpine:[^:]*:/alpine:*:/' /etc/shadow && \
    adduser -D -s /bin/sh lab && echo 'lab:Made-up-lab-pass-1' | chpasswd -c sha512
COPY --from=build /opt/ssh /opt/ssh
RUN /opt/ssh/bin/ssh-keygen -q -t ed25519 -N '' -f /opt/ssh/etc/ssh_host_ed25519_key && \
    printf '%s\n' 'HostKey /opt/ssh/etc/ssh_host_ed25519_key' 'PasswordAuthentication yes' > /opt/ssh/etc/sshd_config
CMD ["/opt/ssh/sbin/sshd", "-D", "-e", "-f", "/opt/ssh/etc/sshd_config"]
