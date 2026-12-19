# vulhub's Salt recipe (base/saltstack/3002) at 3002.1, which fixed
# CVE-2020-16846 (the SSH client's shell injection) and CVE-2020-25592.
# Jinja2 and MarkupSafe pinned to releases of the time.
FROM python:3.7

RUN set -ex \
    && apt-get update \
    && apt-get install -y --no-install-recommends dumb-init openssh-server cron \
    && pip3 install --no-cache-dir salt==3002.1 pycryptodomex==3.9.9 CherryPy==18.6.0 pyOpenSSL==19.1.0 msgpack==0.6.2 Jinja2==2.11.3 MarkupSafe==1.1.1 \
    && rm -rf /var/lib/apt/lists/*

RUN set -ex \
    && mkdir -p /etc/pki /etc/salt/pki /etc/salt/minion.d/ /etc/salt/master.d /etc/salt/proxy.d /var/cache/salt /var/log/salt /var/run/salt /run/sshd /root/.ssh

COPY saltinit.py /usr/local/bin/saltinit
ENTRYPOINT ["/usr/bin/dumb-init"]
CMD ["/usr/local/bin/saltinit"]
EXPOSE 22 4505 4506 8000

# salt's tls module needs a cryptography of the time: openssl instead.
RUN mkdir -p /etc/pki/tls/certs \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=localhost \
         -keyout /etc/pki/tls/certs/localhost.key -out /etc/pki/tls/certs/localhost.crt
