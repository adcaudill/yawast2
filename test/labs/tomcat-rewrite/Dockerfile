# Tomcat with the RewriteValve on a small application (see rewrite.config).
ARG TOMCAT=tomcat:9.0.108-jdk17
FROM ${TOMCAT}
RUN mkdir -p webapps/ROOT/WEB-INF webapps/ROOT/META-INF webapps/ROOT/files webapps/ROOT/pages webapps/ROOT/docs/guide
COPY rewrite.config web.xml webapps/ROOT/WEB-INF/
COPY context.xml webapps/ROOT/META-INF/
COPY index.html read.jsp read-file.jsp read-safe.jsp webapps/ROOT/
RUN echo "Quarterly report" > webapps/ROOT/files/report.txt \
 && echo "<html><body><h1>About</h1></body></html>" > webapps/ROOT/pages/about.html \
 && echo "Install guide" > webapps/ROOT/docs/guide/install.txt \
 && echo "PNG" > webapps/ROOT/files/logo.png
