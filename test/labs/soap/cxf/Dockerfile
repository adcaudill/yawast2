FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -q dependency:go-offline
COPY src src
RUN mvn -q package -DskipTests
FROM eclipse-temurin:17-jre
COPY --from=build /src/target/catalog-1.jar /app/catalog.jar
COPY --from=build /src/target/lib /app/lib
CMD ["java", "-cp", "/app/catalog.jar:/app/lib/*", "lab.Catalog"]
