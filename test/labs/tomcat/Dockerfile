# One image per lab variant: the Tomcat release and configure.sh's setup.
ARG TOMCAT=tomcat:11.0-jdk21
FROM ${TOMCAT}
ARG VARIANT=current
# The Struts 2 showcase, for app.struts.sample (deployed by the managers
# variant only).
ADD https://repo1.maven.org/maven2/org/apache/struts/struts2-showcase/6.4.0/struts2-showcase-6.4.0.war /tmp/struts2-showcase.war
COPY configure.sh /tmp/configure.sh
RUN sh /tmp/configure.sh "$VARIANT"
