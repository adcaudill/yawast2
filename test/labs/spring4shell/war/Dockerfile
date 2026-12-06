# A Spring MVC WAR on Tomcat. Build args choose the versions:
#   SPRING  Spring Framework version (5.3.17 is vulnerable, 5.3.18 fixed)
#   TOMCAT  Tomcat image tag (9.0.60-jdk11-openjdk; 9.0.62 adds Tomcat's mitigation; -jdk8- for JDK 8)
ARG TOMCAT=9.0.60-jdk11-openjdk
FROM maven:3.9-eclipse-temurin-8 AS build
ARG SPRING=5.3.17
WORKDIR /src
COPY pom.xml .
COPY src src
RUN mvn -q -B -Dspring.version=${SPRING} package

FROM tomcat:${TOMCAT}
RUN rm -rf /usr/local/tomcat/webapps/*
COPY --from=build /src/target/ROOT.war /usr/local/tomcat/webapps/ROOT.war
