FROM eclipse-temurin:17-jdk
ARG TEXT=1.9
WORKDIR /app
RUN curl -fsSLo commons-text.jar https://repo1.maven.org/maven2/org/apache/commons/commons-text/${TEXT}/commons-text-${TEXT}.jar && \
    curl -fsSLo commons-lang3.jar https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar
COPY App.java .
RUN javac -cp commons-text.jar:commons-lang3.jar App.java
CMD ["java", "-cp", ".:commons-text.jar:commons-lang3.jar", "App"]
