# vulhub's Spring Security OAuth demo (MIT), on spring-security-oauth2 2.0.10
# (the fix for CVE-2016-4977; vulhub's image is 2.0.8).
FROM maven:3-eclipse-temurin-8 AS builder

LABEL maintainer="phithon <root@leavesongs.com>"

COPY src/ /usr/src/

WORKDIR /usr/src

RUN cd /usr/src; \
    mvn clean install

# production
FROM eclipse-temurin:8-jre

COPY --from=builder /usr/src/target/demo-0.0.1-SNAPSHOT.jar /spring-security-oauth2-0.0.1-SNAPSHOT.jar

CMD ["java", "-Djava.security.egd=file:/dev/./urandom", "-jar", "/spring-security-oauth2-0.0.1-SNAPSHOT.jar"]