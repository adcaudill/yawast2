# vulhub's Struts 2 upload sample (MIT; base/struts2/s2-067, Apache
# License sample code): one action saving an uploaded file under upload/,
# built against the Struts release given (2.5.32: S2-066 and S2-067;
# 2.5.33: S2-067; 6.4.0: neither). Struts 6.4 needs commons-fileupload 1.5.
FROM maven:3.9.9-eclipse-temurin-17 AS builder
ARG STRUTS=2.5.33
ARG FILEUPLOAD=1.3.3
COPY . /usr/src
RUN cd /usr/src && mvn -q clean package -DskipTests -Dstruts2.version=${STRUTS} -Dfileupload.version=${FILEUPLOAD}

FROM tomcat:9.0.99-jdk17-temurin
COPY --from=builder /usr/src/target/struts2-s2-067.war /usr/local/tomcat/webapps/ROOT.war
