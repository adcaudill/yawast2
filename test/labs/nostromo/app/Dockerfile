# Nostromo nhttpd 1.9.6, from the source a public lab repository keeps
# (bleubyte/nostromo_nhttpd: the upstream tarball, nazgul.ch, which no
# longer answers), serving its sample htdocs on 8080. PATCH=1 applies
# fixed.patch (see README.md).
FROM debian:bookworm-slim
ARG PATCH=0
COPY fixed.patch /tmp/fixed.patch
COPY nhttpd.conf /tmp/nhttpd.conf
RUN set -ex \
 && apt-get update && apt-get install -y --no-install-recommends ca-certificates make gcc libc6-dev libssl-dev git groff-base patch \
 && git clone https://github.com/bleubyte/nostromo_nhttpd.git /usr/src/n \
 && cd /usr/src/n/nostromo \
 && if [ "$PATCH" = 1 ]; then patch -p1 < /tmp/fixed.patch; fi \
 && make && make install \
 && mkdir -p /var/nostromo/logs && chmod 777 /var/nostromo/logs \
 && cp /tmp/nhttpd.conf /var/nostromo/conf/nhttpd.conf \
 && apt-get purge -y --auto-remove make gcc git patch && rm -rf /var/lib/apt/lists/* /usr/src/n
EXPOSE 8080
CMD ["sh", "-c", "/usr/local/sbin/nhttpd && exec tail -f /dev/null"]
