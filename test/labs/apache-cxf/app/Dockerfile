# vulhub's Apache CXF test service (MIT; base/apache-cxf): one SOAP
# operation whose parameter is a bean, built against the CXF release given.
FROM maven:3.9.9-eclipse-temurin-8 AS builder
ARG CXF=3.5.4
COPY ./ /usr/src
RUN cd /usr/src && mvn -q clean package -DskipTests -Dcxf-version=${CXF}

FROM eclipse-temurin:8-jre
WORKDIR /app
COPY --from=builder /usr/src/target/*.jar /app/cxf.jar
EXPOSE 8080
CMD ["java", "-jar", "/app/cxf.jar"]
