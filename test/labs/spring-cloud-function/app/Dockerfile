FROM maven:3-eclipse-temurin-11 AS build
ARG SCF=3.2.2
COPY . /src
RUN cd /src && mvn -q -B package -DskipTests -Dspring-cloud-function.version=$SCF
FROM eclipse-temurin:11-jre
COPY --from=build /src/target/app.jar /app.jar
CMD ["java", "-jar", "/app.jar"]
