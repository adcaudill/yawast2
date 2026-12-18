# vulhub's S2-061 app (MIT): a tag whose id attribute is %{id}, evaluated
# again. Built with the Struts version given: 2.5.26 for the fixed side.
FROM maven:3-eclipse-temurin-8
ARG STRUTS=2.5.26
COPY ./ /usr/src/
WORKDIR /usr/src
RUN sed -i "s#<version>2.5.25</version>#<version>${STRUTS}</version>#" pom.xml && mvn -q compile jetty:help
EXPOSE 8080
CMD ["mvn", "-q", "jetty:run"]
