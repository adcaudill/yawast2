# Apache httpd running a CGI script under bash 4.3, built from GNU's
# release with patches up to PATCHES: 0 is the original release
# (CVE-2014-6271 and CVE-2014-6278), 26 leaves only CVE-2014-6278, and
# "system" uses the image's own, patched, bash.
FROM debian:bookworm AS build
ARG PATCHES=0
RUN apt-get update && apt-get install -y --no-install-recommends build-essential curl ca-certificates patch bison && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL https://ftp.gnu.org/gnu/bash/bash-4.3.tar.gz | tar xz
WORKDIR /src/bash-4.3
RUN if [ "$PATCHES" != "system" ] && [ "$PATCHES" -gt 0 ]; then \
      for i in $(seq -w 1 $PATCHES); do \
        curl -fsSL https://ftp.gnu.org/gnu/bash/bash-4.3-patches/bash43-0$i | patch -p0 -s; \
      done; \
    fi
RUN CFLAGS="-O2 -std=gnu89 -fcommon -Wno-implicit-function-declaration" ./configure --prefix=/opt/bash43 --without-bash-malloc >/dev/null && make -j"$(nproc)" >/dev/null && make install >/dev/null

FROM httpd:2.4
ARG PATCHES=0
COPY --from=build /opt/bash43/bin/bash /opt/bash43/bin/bash
RUN sed -i 's/^\(\s*\)#\(LoadModule cgid_module\)/\1\2/' conf/httpd.conf && \
    chmod 755 cgi-bin/printenv cgi-bin/test-cgi && \
    sed -i '1s|.*|#!/usr/bin/perl|' cgi-bin/printenv && sed -i '1s|.*|#!/bin/sh|' cgi-bin/test-cgi
COPY status.cgi /usr/local/apache2/cgi-bin/status.cgi
RUN if [ "$PATCHES" = "system" ]; then sed -i '1s|.*|#!/bin/bash|' cgi-bin/status.cgi; fi && chmod 755 cgi-bin/status.cgi
COPY index.html /usr/local/apache2/htdocs/index.html
