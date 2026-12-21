# Microsoft's Open Management Infrastructure (OMI) from its release
# packages, at the release given (1.6.8-0: CVE-2021-38647, OMIGOD; 1.6.8-1:
# fixed), listening for WS-Management over HTTP on 5985, as Azure's agents
# configure it.
FROM ubuntu:20.04
ARG OMI=1.6.8-0
RUN set -ex \
    && apt-get update && apt-get install -y --no-install-recommends ca-certificates curl libssl1.1 \
    && curl -fsSL -o /tmp/omi.deb https://github.com/microsoft/omi/releases/download/v${OMI}/omi-${OMI}.ssl_110.ulinux.x64.deb \
    && (dpkg -i /tmp/omi.deb || apt-get -f install -y) \
    && rm -f /tmp/omi.deb && rm -rf /var/lib/apt/lists/* \
    && sed -i 's/^httpport=.*/httpport=5985/; s/^#\{0,1\}httpport=.*/httpport=5985/' /etc/opt/omi/conf/omiserver.conf \
    && grep -q '^httpport=5985' /etc/opt/omi/conf/omiserver.conf || echo 'httpport=5985' >> /etc/opt/omi/conf/omiserver.conf
EXPOSE 5985
CMD ["/opt/omi/bin/omiserver"]
