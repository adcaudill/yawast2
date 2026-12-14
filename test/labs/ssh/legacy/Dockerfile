# OpenSSH 9.3p1 built from source (before regreSSHion's and Terrapin's
# fixes), configured for old clients: passwords, CBC and 3DES, SHA-1 key
# exchange and MACs, ssh-rsa signatures, and a 1024-bit RSA host key.
FROM debian:bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential curl ca-certificates zlib1g-dev libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-9.3p1.tar.gz | tar xz
WORKDIR /src/openssh-9.3p1
RUN ./configure --prefix=/opt/ssh --sysconfdir=/opt/ssh/etc --with-privsep-path=/var/empty >/dev/null && make -j"$(nproc)" >/dev/null && make install-nokeys >/dev/null
FROM debian:bookworm
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 zlib1g && rm -rf /var/lib/apt/lists/* && \
    mkdir -p /var/empty && useradd -r -d /var/empty -s /usr/sbin/nologin sshd
COPY --from=build /opt/ssh /opt/ssh
RUN /opt/ssh/bin/ssh-keygen -q -t rsa -b 1024 -N '' -f /opt/ssh/etc/ssh_host_rsa_key && \
    /opt/ssh/bin/ssh-keygen -q -t ed25519 -N '' -f /opt/ssh/etc/ssh_host_ed25519_key && \
    printf '%s\n' 'HostKey /opt/ssh/etc/ssh_host_rsa_key' 'HostKey /opt/ssh/etc/ssh_host_ed25519_key' \
      'PasswordAuthentication yes' 'KbdInteractiveAuthentication yes' 'RequiredRSASize 1024' \
      'KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1' \
      'Ciphers +aes128-cbc,3des-cbc' 'MACs +hmac-sha1,hmac-md5' 'HostKeyAlgorithms +ssh-rsa' > /opt/ssh/etc/sshd_config
CMD ["/opt/ssh/sbin/sshd", "-D", "-e", "-f", "/opt/ssh/etc/sshd_config"]
