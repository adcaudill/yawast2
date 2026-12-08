FROM tomcat:9.0-jdk17
WORKDIR /usr/local/tomcat/webapps/ROOT
COPY src /tmp/src
COPY web.xml WEB-INF/web.xml
RUN mkdir -p WEB-INF/classes && javac -cp /usr/local/tomcat/lib/servlet-api.jar -d WEB-INF/classes /tmp/src/lab/*.java \
 && printf '<html><body><h1>Lab</h1><a href="/profile">profile</a></body></html>' > index.html
