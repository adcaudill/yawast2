# The same app as a Spring Boot executable JAR (Spring Boot 2.6.5: Spring
# Framework 5.3.17, embedded Tomcat 9.0.60).
FROM maven:3.9-eclipse-temurin-11 AS build
WORKDIR /src
COPY pom.xml .
COPY src src
RUN mvn -q -B package

FROM eclipse-temurin:11-jre
COPY --from=build /src/target/app.jar /app.jar
CMD ["java", "-jar", "/app.jar"]
