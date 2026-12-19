# The Config Server at the release given.
FROM maven:3-eclipse-temurin-8 AS build
ARG CONFIG=2.2.2.RELEASE
COPY pom.xml /src/
COPY src /src/src
RUN cd /src && mvn -q -B package -DskipTests -Dconfig.version=$CONFIG
FROM eclipse-temurin:8-jre
COPY --from=build /src/target/config-1.jar /app.jar
EXPOSE 8888
CMD ["java", "-jar", "/app.jar"]
