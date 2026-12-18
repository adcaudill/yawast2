# vulhub's Elasticsearch 1.x images (MIT) with the head site plugin, as
# vulhub's CVE-2015-3337 lab installs it.
ARG ES=1.4.4
FROM vulhub/elasticsearch:${ES}
RUN plugin -install mobz/elasticsearch-head
