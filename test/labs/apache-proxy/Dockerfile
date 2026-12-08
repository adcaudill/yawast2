# Apache httpd as a reverse proxy (PROXY: the ProxyPass prefix, or "none")
# in front of the lab's backend.
ARG HTTPD=httpd:2.4.48
FROM ${HTTPD}
ARG PROXY=/
# The port it listens on inside, the same as outside, so the server reaches
# itself at the address the scanner uses (http://localhost:PORT/).
ARG PORT=80
RUN sed -i "s/^Listen 80$/Listen $PORT/" conf/httpd.conf \
 && printf '<html><body><h1>Front</h1><a href="/api/status">status</a></body></html>' > htdocs/index.html \
 && if [ "$PROXY" != none ]; then \
      sed -i 's|^#LoadModule proxy_module|LoadModule proxy_module|; s|^#LoadModule proxy_http_module|LoadModule proxy_http_module|' conf/httpd.conf \
      && printf 'ProxyPass %s http://backend%s\nProxyPassReverse %s http://backend%s\n' "$PROXY" "$PROXY" "$PROXY" "$PROXY" >> conf/httpd.conf; \
    fi
