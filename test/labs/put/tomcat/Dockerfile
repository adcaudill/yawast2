FROM tomcat:11.0-jdk21
ARG READONLY=true
RUN mkdir -p webapps/ROOT/docs && echo guide > webapps/ROOT/docs/guide.txt \
 && printf '<html><body><h1>App</h1><a href="/docs/guide.txt">guide</a></body></html>' > webapps/ROOT/index.html \
 && if [ "$READONLY" = false ]; then sed -i 's|<servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class>|&<init-param><param-name>readonly</param-name><param-value>false</param-value></init-param>|' conf/web.xml; fi
