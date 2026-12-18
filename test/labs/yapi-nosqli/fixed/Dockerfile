# vulhub's YApi recipe (base/yapi/1.10.2) at v1.12.0, the release that
# fixed the token lookups' NoSQL injection. Its lock file's URLs name a
# dead mirror: dropped, so npm fetches each locked version from its
# registry.
FROM node:14
RUN set -ex \
    && cd /usr/src \
    && wget -qO- https://github.com/YMFE/yapi/archive/refs/tags/v1.12.0.tar.gz | tar zx --strip-components=1 \
    && cp config_example.json ../config.json \
    && sed -i '/"resolved":/d' package-lock.json
RUN cd /usr/src && npm install --production --no-audit --no-fund
RUN set -ex \
    && printf 'deb http://archive.debian.org/debian buster main\n' > /etc/apt/sources.list \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends wait-for-it \
    && rm -rf /var/lib/apt/lists/*
COPY docker-entrypoint.sh /docker-entrypoint.sh
WORKDIR /usr/src
ENTRYPOINT ["bash", "/docker-entrypoint.sh"]
CMD ["npm", "start"]
