FROM tomcat:11.0-jdk21
# Two contexts with the same pages: /rewrite keeps Tomcat's default session
# tracking (cookies and URL rewriting), /cookies tracks by cookie only.
COPY rewrite/ /usr/local/tomcat/webapps/rewrite/
COPY rewrite/ /usr/local/tomcat/webapps/cookies/
COPY cookies-web.xml /usr/local/tomcat/webapps/cookies/WEB-INF/web.xml
