# GoAhead 3.6.5 (fixed: CGI variables from the request are prefixed),
# built as vulhub's base/goahead builds 3.6.4, from vulhub's mirror of the
# source, with its CGI route on /var/www/goahead.
FROM debian:bookworm-slim
RUN set -ex \
 && apt-get update && apt-get install -y --no-install-recommends ca-certificates wget make gcc libc6-dev perl-base \
 && mkdir -p /usr/src/goahead && wget -qO- https://github.com/vulhub/goahead/archive/v3.6.5.tar.gz | tar zx --strip-components 1 -C /usr/src/goahead \
 && cd /usr/src/goahead && make && make install \
 && cp src/self.key src/self.crt /etc/goahead/ \
 && mkdir -p /var/www/goahead/cgi-bin \
 && sed -e 's!^route uri=/cgi-bin dir=cgi-bin handler=cgi$!route uri=/cgi-bin dir=/var/www/goahead handler=cgi!' -i /etc/goahead/route.txt \
 && apt-get purge -y --auto-remove wget make gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY index /var/www/goahead/cgi-bin/index
CMD ["goahead", "-v", "--home", "/etc/goahead", "/var/www/goahead"]
