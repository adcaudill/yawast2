FROM maven:3-eclipse-temurin-11 AS build
ARG SHIRO=1.5.1
COPY . /src
RUN cd /src && mvn -q -B package -DskipTests -Dshiro.version=$SHIRO
FROM eclipse-temurin:11-jre
COPY --from=build /src/target/app.jar /app.jar
CMD ["java", "-jar", "/app.jar"]
