# Postfix built from source at the release given (VERSION), with TLS:
# 2.7.2 runs commands sent with STARTTLS after the handshake
# (CVE-2011-0411); 2.7.3 fixed it. Ubuntu 14.04's compiler and OpenSSL
# build the 2011 sources; makedefs is told that today's kernels are Linux.
FROM ubuntu:14.04 AS build
ARG VERSION=2.7.2
RUN apt-get update -q && apt-get install -yq --no-install-recommends build-essential libssl-dev libdb-dev m4 curl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL http://ftp.porcupine.org/mirrors/postfix-release/official/postfix-${VERSION}.tar.gz | tar -xz -C /tmp && \
    cd /tmp/postfix-${VERSION} && sed -i 's/Linux.2\*)/Linux.[2-9]*)/' makedefs && \
    make makefiles CCARGS="-DUSE_TLS" AUXLIBS="-lssl -lcrypto -lnsl -lresolv" >/dev/null && make >/dev/null 2>&1 && \
    groupadd postfix && groupadd postdrop && useradd -g postfix -d /nonexistent -s /bin/false postfix && \
    sh postfix-install -non-interactive install_root=/out manpage_directory=/usr/share/man >/dev/null

FROM ubuntu:14.04
RUN apt-get update -q && apt-get install -yq --no-install-recommends libssl1.0.0 libdb5.3 openssl && rm -rf /var/lib/apt/lists/* && \
    groupadd postfix && groupadd postdrop && useradd -g postfix -d /nonexistent -s /bin/false postfix
COPY --from=build /out/ /
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/postfix/key.pem -out /etc/postfix/cert.pem -days 30 \
      -subj "/CN=mail.lab.test" 2>/dev/null && \
    postconf -e myhostname=mail.lab.test inet_interfaces=all inet_protocols=ipv4 mynetworks=127.0.0.0/8 \
      smtpd_tls_security_level=may smtpd_tls_cert_file=/etc/postfix/cert.pem smtpd_tls_key_file=/etc/postfix/key.pem && \
    echo "postmaster: root" > /etc/aliases && newaliases && postfix set-permissions
EXPOSE 25
# Postfix 2.7 has no foreground mode: start it, and stay up.
CMD ["sh", "-c", "postfix start && exec tail -f /dev/null"]
