# vulhub's Spring Boot H2 console demo (MIT), built with the H2 version
# given: 2.1.210 for the fixed side of the lab.
FROM maven:3-eclipse-temurin-8 AS builder
ARG H2=2.1.210
COPY pom.xml /usr/src/pom.xml
COPY src /usr/src/src
WORKDIR /usr/src
RUN mvn -q -U clean package -Dmaven.test.skip=true -Dh2.version=${H2}

FROM eclipse-temurin:8-jre
COPY --from=builder /usr/src/target/h2-console-demo-0.0.1-SNAPSHOT.jar /app.jar
CMD ["java", "-jar", "/app.jar"]
