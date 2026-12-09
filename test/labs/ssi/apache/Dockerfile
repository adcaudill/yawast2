FROM httpd:2.4
# A reverse proxy that parses the application's HTML for SSI, as
# mod_include's output filter does when it's set for a content type.
RUN sed -i -e 's/^#LoadModule include_module/LoadModule include_module/' \
           -e 's/^#LoadModule proxy_module/LoadModule proxy_module/' \
           -e 's/^#LoadModule proxy_http_module/LoadModule proxy_http_module/' conf/httpd.conf \
 && printf '<Location />\n  Options +IncludesNOEXEC\n  AddOutputFilterByType INCLUDES text/html\n</Location>\nProxyPass / http://app:8000/\nProxyPassReverse / http://app:8000/\n' >> conf/httpd.conf
