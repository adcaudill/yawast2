# ManageEngine Password Manager Pro from ManageEngine's public archive
# (archives.manageengine.com), installed silently.
FROM debian:12
ARG BUILD
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl procps && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/pmp.bin "https://archives.manageengine.com/passwordmanagerpro/${BUILD}/ManageEngine_PMP_64bit.bin" \
 && chmod +x /tmp/pmp.bin && /tmp/pmp.bin -i silent && rm -f /tmp/pmp.bin \
 && test -x /root/ManageEngine/PMP/bin/pmp.sh
# The bundled PostgreSQL won't run as root, and wants its data directory 0700.
RUN useradd -m pmp && chmod 755 /root && chown -R pmp:pmp /root/ManageEngine \
 && chmod 700 /root/ManageEngine/PMP/pgsql/data
USER pmp
WORKDIR /root/ManageEngine/PMP/bin
# pmp.sh start only sets the environment up and unpacks the jars, then
# says to use the wrapper: do that now, and run the wrapper in the foreground.
RUN sh pmp.sh start
EXPOSE 7272
CMD ["./wrapper", "../conf/wrapper_lin.conf"]
