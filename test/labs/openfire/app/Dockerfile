# vulhub's Openfire build (MIT): set up, on the embedded database, at the
# version given (4.7.5 for the fixed side of the lab).
FROM eclipse-temurin:17-jre
ARG OPENFIRE=4_7_5
ADD https://github.com/igniterealtime/Openfire/releases/download/v4.7.5/openfire_${OPENFIRE}.tar.gz /tmp/openfire.tar.gz
RUN mkdir /mnt/openfire && tar xzf /tmp/openfire.tar.gz -C /mnt/openfire --strip-components=1 && rm /tmp/openfire.tar.gz
COPY openfire.xml /mnt/openfire/conf/openfire.xml
EXPOSE 9090
WORKDIR /mnt/openfire
CMD ["/mnt/openfire/bin/openfire", "run"]
