# vulhub's Spring Data web example (MIT; base/spring/spring-data-commons:
# a user registration form bound to a projected payload), built against the
# Spring Data Commons release given (2.0.5: CVE-2018-1273; 2.0.6: fixed).
FROM maven:3-jdk-8 AS builder
ARG COMMONS=2.0.5.RELEASE
COPY ./ /usr/src
RUN cd /usr/src && mvn -q clean install -DskipTests -Dcommons.version=${COMMONS}

FROM eclipse-temurin:8-jre
COPY --from=builder /usr/src/target/spring-data-web-example-2.0.0.RELEASE.jar /app.jar
CMD ["java", "-Djava.security.egd=file:/dev/./urandom", "-jar", "/app.jar"]
