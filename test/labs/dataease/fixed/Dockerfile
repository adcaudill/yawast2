# vulhub's DataEase build (MIT): the official image, pointed at the lab's
# MySQL. At the release given: v2.10.11 is fixed for every CVE here; v2.10.8
# for CVE-2025-32966 (H2 URLs checked) but not CVE-2025-49001.
ARG DATAEASE=v2.10.11
FROM registry.cn-qingdao.aliyuncs.com/dataease/dataease:${DATAEASE}
COPY application.yml /opt/apps/config/application.yml
ENV JAVA_OPTIONS="-Dfile.encoding=utf-8 -Dloader.path=/opt/apps -Dspring.config.additional-location=/opt/apps/config/"
EXPOSE 8100
