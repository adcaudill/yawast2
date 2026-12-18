# vulhub's Spring Boot on Jetty app (MIT): static resources served by Spring
# MVC on embedded Jetty, built on the Spring Boot version given (3.5.5,
# with Spring Framework 6.2.10, the open-source fix, for the fixed side;
# 6.1's fix shipped only commercially).
FROM maven:3.9-eclipse-temurin-17 AS builder
ARG BOOT=3.5.5
COPY ./ /usr/src
RUN cd /usr/src && sed -i "0,/<version>3.2.4<\/version>/s//<version>${BOOT}<\/version>/" pom.xml \
    && mvn -q -U clean package -Dmaven.test.skip=true

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=builder /usr/src/target/app.jar /app/app.jar
EXPOSE 8080
CMD ["java", "-jar", "/app/app.jar"]
