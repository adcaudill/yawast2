# vulhub's Spring Cloud Gateway demo (MIT), built with the gateway version
# given: 3.1.1 for the fixed side of the lab.
FROM maven:3-eclipse-temurin-8 AS builder
ARG GATEWAY=3.1.1
COPY ./ /usr/src
RUN cd /usr/src && mvn -q -U clean package -Dmaven.test.skip=true -Dgateway.version=${GATEWAY}

FROM eclipse-temurin:8-jre
COPY --from=builder /usr/src/target/spring-cloud-gateway-0.0.1-SNAPSHOT.jar /app.jar
CMD ["java", "-jar", "/app.jar"]
