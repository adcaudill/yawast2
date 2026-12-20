# vulhub's Grafana with DuckDB (MIT; base/grafana/11.0.0: DuckDB's CLI on
# the PATH, which SQL expressions run), at the Grafana release given
# (11.0.0: CVE-2024-9264; 11.0.6: fixed).
ARG GRAFANA=11.0.0
FROM grafana/grafana:${GRAFANA}-ubuntu
USER root
RUN set -ex \
    && apt-get update \
    && apt-get install -y --no-install-recommends wget unzip ca-certificates \
    && wget -q -O /tmp/duckdb.zip https://github.com/duckdb/duckdb/releases/download/v1.0.0/duckdb_cli-linux-amd64.zip \
    && unzip /tmp/duckdb.zip -d /usr/local/bin/ \
    && chmod +x /usr/local/bin/duckdb \
    && rm /tmp/duckdb.zip \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/share/grafana/.duckdb \
    && chown grafana:root /usr/share/grafana/.duckdb
USER grafana
