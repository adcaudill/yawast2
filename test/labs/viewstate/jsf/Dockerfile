# A JSF page on Tomcat 9: IMPL is myfaces22, mojarra22, or mojarra21;
# SAVING is client or server; ENCRYPT (MyFaces only) false turns client-state
# encryption off.
FROM tomcat:9.0-jdk11
ARG IMPL=myfaces22
ARG SAVING=client
ARG ENCRYPT=true
WORKDIR /usr/local/tomcat/webapps/ROOT/WEB-INF/lib
RUN rm -rf /usr/local/tomcat/webapps/ROOT/*.jsp; M=https://repo1.maven.org/maven2; case "$IMPL" in \
  myfaces22) for u in org/apache/myfaces/core/myfaces-api/2.2.15/myfaces-api-2.2.15.jar org/apache/myfaces/core/myfaces-impl/2.2.15/myfaces-impl-2.2.15.jar \
      commons-beanutils/commons-beanutils/1.9.4/commons-beanutils-1.9.4.jar commons-collections/commons-collections/3.2.2/commons-collections-3.2.2.jar \
      commons-digester/commons-digester/1.8/commons-digester-1.8.jar commons-logging/commons-logging/1.2/commons-logging-1.2.jar commons-codec/commons-codec/1.15/commons-codec-1.15.jar; do \
      curl -sSfLO "$M/$u"; done ;; \
  mojarra22) curl -sSfLO "$M/org/glassfish/javax.faces/2.2.20/javax.faces-2.2.20.jar" ;; \
  mojarra21) curl -sSfLO "$M/com/sun/faces/jsf-api/2.1.29/jsf-api-2.1.29.jar" && curl -sSfLO "$M/com/sun/faces/jsf-impl/2.1.29/jsf-impl-2.1.29.jar" ;; \
  esac && ls
WORKDIR /usr/local/tomcat
COPY index.xhtml webapps/ROOT/
COPY web.xml /tmp/web.xml
RUN sed "s/@SAVING@/$SAVING/; s/@ENCRYPT@/$ENCRYPT/" /tmp/web.xml > webapps/ROOT/WEB-INF/web.xml
