# Apache ActiveMQ 6.2.3 (fixed: addNetworkConnector refuses vm:// URIs that
# configure a broker), built as vulhub's base/activemq builds 6.2.2,
# without its debugger.
FROM eclipse-temurin:17-jre
ENV ACTIVEMQ_VERSION=6.2.3
ENV ACTIVEMQ_HOME=/opt/activemq
RUN set -ex \
    && mkdir -p "${ACTIVEMQ_HOME}" \
    && curl -fsSL "https://archive.apache.org/dist/activemq/${ACTIVEMQ_VERSION}/apache-activemq-${ACTIVEMQ_VERSION}-bin.tar.gz" \
        | tar xz --strip-components=1 -C "${ACTIVEMQ_HOME}" \
    && sed -i 's/127\.0\.0\.1/0.0.0.0/' "${ACTIVEMQ_HOME}/conf/jetty.xml" \
    && sed -i '/<strict-checking\/>/d' "${ACTIVEMQ_HOME}/conf/jolokia-access.xml"
WORKDIR ${ACTIVEMQ_HOME}
EXPOSE 61616 8161
CMD ["/opt/activemq/bin/activemq", "console"]
