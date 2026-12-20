# vulhub's XStream sample (MIT; base/xstream): a Spring Boot app that reads
# the request body with XStream, built against the release given (1.4.16:
# CVE-2021-29505; 1.4.17: fixed).
FROM maven:3.8.1-jdk-8 AS builder
ARG XSTREAM=1.4.16
COPY ./ /usr/src/
RUN cd /usr/src && mvn -q package -DskipTests -Dxstream.version=${XSTREAM}

FROM eclipse-temurin:8-jre
COPY --from=builder /usr/src/target/xstream-sample-1.4.15-SNAPSHOT.jar /xstream-sample.jar
EXPOSE 8080
CMD ["java", "-jar", "/xstream-sample.jar"]
