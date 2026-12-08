FROM tomcat:9.0-jdk17
COPY src /src
RUN mkdir -p /usr/local/tomcat/webapps/ROOT/WEB-INF/classes \
 && javac -cp /usr/local/tomcat/lib/servlet-api.jar -d /usr/local/tomcat/webapps/ROOT/WEB-INF/classes /src/lab/*.java
COPY web.xml /usr/local/tomcat/webapps/ROOT/WEB-INF/web.xml
COPY index.html /usr/local/tomcat/webapps/ROOT/index.html
