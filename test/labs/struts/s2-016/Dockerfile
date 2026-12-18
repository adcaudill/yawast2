# vulhub's S2-016 environment (MIT): Struts 2.3.13's example application.
FROM vulhub/tomcat:8.5
RUN set -ex \
    && rm -rf /usr/local/tomcat/webapps/* \
    && chmod a+x /usr/local/tomcat/bin/*.sh
ADD https://file.vulhub.org/download/struts2/s2-016/ROOT.war /usr/local/tomcat/webapps/ROOT.war
EXPOSE 8080
