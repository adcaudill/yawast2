# vulhub's DataEase build (MIT): the official image, pointed at the lab's
# MySQL. At v2.10.11, fixed for both CVEs.
FROM registry.cn-qingdao.aliyuncs.com/dataease/dataease:v2.10.11
COPY application.yml /opt/apps/config/application.yml
ENV JAVA_OPTIONS="-Dfile.encoding=utf-8 -Dloader.path=/opt/apps -Dspring.config.additional-location=/opt/apps/config/"
EXPOSE 8100
