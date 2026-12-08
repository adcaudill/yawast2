ARG VERSION=2.4.53
FROM httpd:${VERSION}
ARG REQTIMEOUT=off
COPY site/ /usr/local/apache2/htdocs/
COPY httpd/lab.conf /usr/local/apache2/conf/lab.conf
COPY httpd/noreqtimeout.conf /usr/local/apache2/conf/noreqtimeout.conf
RUN echo "Include conf/lab.conf" >> /usr/local/apache2/conf/httpd.conf && \
    if [ "$REQTIMEOUT" = off ]; then echo "Include conf/noreqtimeout.conf" >> /usr/local/apache2/conf/httpd.conf; fi
