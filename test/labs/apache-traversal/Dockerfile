# Apache httpd as shipped, or with the root directory allowed (GRANTED),
# and mod_cgi loaded (CGI), the conditions CVE-2021-41773 and CVE-2021-42013
# need for reading files and running programs.
ARG HTTPD=httpd:2.4.49
FROM ${HTTPD}
ARG GRANTED=no
ARG CGI=no
RUN printf '<html><body><h1>Lab</h1><a href="/docs/guide.html">guide</a></body></html>' > htdocs/index.html \
 && mkdir -p htdocs/docs && echo '<html><body>guide</body></html>' > htdocs/docs/guide.html \
 && if [ "$GRANTED" = yes ]; then sed -i '/^<Directory \/>/,/^<\/Directory>/ s/Require all denied/Require all granted/' conf/httpd.conf; fi \
 && if [ "$CGI" = yes ]; then sed -i 's|^\t#LoadModule cgid_module|\tLoadModule cgid_module|; s|^\t#LoadModule cgi_module|\tLoadModule cgi_module|' conf/httpd.conf; fi
