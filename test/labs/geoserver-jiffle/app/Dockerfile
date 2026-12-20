# GeoServer with its WPS extension, built as vulhub's base/geoserver builds
# 2.17.2 (on a current Java 11 image, without its debugger port), at the release given: 2.20.4 is the
# first with JAI-EXT 1.1.22 (CVE-2022-24816 fixed).
FROM eclipse-temurin:11-jre-jammy
ARG GEOSERVER_VERSION=2.20.4
RUN set -ex \
    && apt-get update \
    && apt-get install -y --no-install-recommends curl unzip ca-certificates \
    && curl -fsSL https://sourceforge.net/projects/geoserver/files/GeoServer/${GEOSERVER_VERSION}/geoserver-${GEOSERVER_VERSION}-bin.zip/download -o /tmp/geoserver.zip \
    && curl -fsSL https://sourceforge.net/projects/geoserver/files/GeoServer/${GEOSERVER_VERSION}/extensions/geoserver-${GEOSERVER_VERSION}-wps-plugin.zip/download -o /tmp/geoserver-wps-plugin.zip \
    && mkdir /mnt/geoserver \
    && unzip -q /tmp/geoserver.zip -d /mnt/geoserver \
    && unzip -q -o /tmp/geoserver-wps-plugin.zip -d /mnt/geoserver/webapps/geoserver/WEB-INF/lib -x "*.md" \
    && rm -rf /tmp/geoserver.zip /tmp/geoserver-wps-plugin.zip /var/lib/apt/lists/*
EXPOSE 8080
WORKDIR /mnt/geoserver
CMD [ "/mnt/geoserver/bin/startup.sh" ]
