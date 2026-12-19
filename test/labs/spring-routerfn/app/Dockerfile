# A WebFlux.fn app serving /files/** from /app/files (RouterFunctions.resources),
# built on the Spring Boot version given.
FROM maven:3.9-eclipse-temurin-17 AS builder
ARG BOOT
COPY pom.xml /usr/src/pom.xml
COPY src /usr/src/src
RUN cd /usr/src && sed -i "s/BOOT_VERSION/${BOOT}/" pom.xml && mvn -q clean package -Dmaven.test.skip=true

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=builder /usr/src/target/app.jar /app/app.jar
COPY files /app/files
EXPOSE 8080
CMD ["java", "-jar", "/app/app.jar"]
