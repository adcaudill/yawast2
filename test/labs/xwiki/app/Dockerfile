# XWiki's demo distribution (Jetty and HSQLDB, the standard flavor already
# installed) at the version given.
FROM eclipse-temurin:17-jre
ARG XWIKI=15.10.11
RUN set -ex \
    && apt-get update && apt-get install -y --no-install-recommends unzip curl && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /tmp/xwiki.zip "https://nexus.xwiki.org/nexus/content/groups/public/org/xwiki/platform/xwiki-platform-distribution-flavor-jetty-hsqldb/${XWIKI}/xwiki-platform-distribution-flavor-jetty-hsqldb-${XWIKI}.zip" \
    && unzip -q /tmp/xwiki.zip -d /opt \
    && mv /opt/xwiki-platform-distribution-flavor-jetty-hsqldb-${XWIKI} /opt/xwiki \
    && rm /tmp/xwiki.zip
WORKDIR /opt/xwiki
EXPOSE 8080
CMD ["bash", "start_xwiki.sh", "-p", "8080", "-ni"]
