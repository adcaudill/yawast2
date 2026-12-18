# Supervisor's web interface as vulhub builds it (MIT), at the version given.
FROM python:2.7
ARG SUPERVISOR=3.3.3
RUN set -ex \
    && pip install "supervisor==${SUPERVISOR}" \
    && echo_supervisord_conf > /usr/local/etc/supervisord.conf \
    && printf '[inet_http_server]\nport=0.0.0.0:9001\n' >> /usr/local/etc/supervisord.conf
CMD ["supervisord", "-n", "--user", "nobody", "-c", "/usr/local/etc/supervisord.conf"]
