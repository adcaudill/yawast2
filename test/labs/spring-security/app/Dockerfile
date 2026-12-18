# vulhub's Spring Security demo (MIT): /admin/* guarded by
# regexMatchers("/admin/.*"), built with the Spring Security version given.
FROM maven:3-eclipse-temurin-8 AS builder
ARG SECURITY=5.6.4
COPY ./code/ /usr/src/
WORKDIR /usr/src
RUN mvn -q -U clean package -Dmaven.test.skip=true -Dspring-security.version=${SECURITY}

FROM eclipse-temurin:8-jre
COPY --from=builder /usr/src/target/com.vulhub.authzvuln-0.0.1-SNAPSHOT.jar /demo.jar
CMD ["java", "-jar", "/demo.jar"]
