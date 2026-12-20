# vulhub's Spring Data REST example (MIT; base/spring/spring-rest-data: a
# customers repository exported over REST, one customer stored), built
# against the Spring Data REST release given (2.6.6: CVE-2017-8046;
# 2.6.9: fixed).
FROM maven:3-jdk-8 AS builder
ARG REST=2.6.6.RELEASE
COPY ./ /usr/src/
RUN cd /usr/src && mvn -q clean install -DskipTests -Drest.version=${REST}

FROM eclipse-temurin:8-jre
COPY --from=builder /usr/src/target/spring-rest-data-demo-2.0.0.BUILD.jar /app.jar
CMD ["java", "-Djava.security.egd=file:/dev/./urandom", "-jar", "/app.jar"]
