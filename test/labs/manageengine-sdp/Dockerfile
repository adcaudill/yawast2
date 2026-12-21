# ManageEngine ServiceDesk Plus from ManageEngine's public archive
# (archives.manageengine.com), installed silently.
FROM debian:12
ARG BUILD
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl procps && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/sdp.bin "https://archives.manageengine.com/service-desk/${BUILD}/ManageEngine_ServiceDesk_Plus_64bit.bin" \
 && chmod +x /tmp/sdp.bin \
 && /tmp/sdp.bin -i silent \
 && rm -f /tmp/sdp.bin && test -x /root/ManageEngine/ServiceDesk/bin/run.sh
# The silent install leaves the jars packed: unpack them with the bundled
# Java 8's unpack200, as the interactive installer does.
RUN cd /root/ManageEngine/ServiceDesk \
 && find . -name "*.pack.gz" | while read f; do jre/bin/unpack200 -r "$f" "${f%.pack.gz}.jar"; done \
 && test -f lib/SDUtils.jar
# Its bundled PostgreSQL won't run as root.
RUN useradd -m sdp && chmod 755 /root && chown -R sdp:sdp /root/ManageEngine \
 && chmod 700 /root/ManageEngine/ServiceDesk/pgsql/data
USER sdp
WORKDIR /root/ManageEngine/ServiceDesk/bin
EXPOSE 8080
CMD ["sh", "run.sh"]
