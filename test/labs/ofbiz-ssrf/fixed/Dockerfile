# vulhub's OFBiz build (MIT): the release from Apache's archive, its
# host-header check relaxed for the lab, data loaded. At 18.12.16, the fix.
FROM eclipse-temurin:8-jdk
ARG VERSION=18.12.16
RUN set -ex \
    && apt-get update && apt-get install -y --no-install-recommends unzip wget perl && rm -rf /var/lib/apt/lists/* \
    && cd /usr/src \
    && wget -q https://archive.apache.org/dist/ofbiz/apache-ofbiz-${VERSION}.zip \
    && unzip -q apache-ofbiz-${VERSION}.zip \
    && mv apache-ofbiz-${VERSION} apache-ofbiz \
    && rm -f apache-ofbiz-${VERSION}.zip
RUN set -ex \
    && cd /usr/src/apache-ofbiz \
    && sed -i '/throw new RequestHandlerException.*not accepted to prevent host header injection/,/You need to set host-headers-allowed property in security.properties file.")/s/^/\/\/ /' framework/webapp/src/main/java/org/apache/ofbiz/webapp/control/RequestHandler.java \
    && ./gradle/init-gradle-wrapper.sh \
    && ./gradlew loadAll
WORKDIR /usr/src/apache-ofbiz
EXPOSE 8443
CMD ["java", "-jar", "./build/libs/ofbiz.jar"]
