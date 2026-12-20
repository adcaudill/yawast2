# OpenTSDB 2.5.0-RC1 (its jar, which has the fix for CVE-2023-25826, the
# key parameter) in vulhub's 2.4.1 image, which runs HBase and gnuplot
# alongside: no 2.5 package is published.
FROM vulhub/opentsdb:2.4.1
RUN set -ex \
    && rm /usr/share/opentsdb/lib/tsdb-2.4.1.jar \
    && wget -qO /usr/share/opentsdb/lib/tsdb-2.5.0-RC1.jar \
       https://github.com/OpenTSDB/opentsdb/releases/download/v2.5.0RC1/tsdb-2.5.0-RC1.jar
