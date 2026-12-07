FROM nginx:1.31
ARG AUTH=off
RUN mkdir -p /usr/share/nginx/html/uploads && chown nginx /usr/share/nginx/html/uploads \
 && echo "uploads" > /usr/share/nginx/html/uploads/readme.txt \
 && printf '<html><body><h1>Files</h1><a href="/uploads/readme.txt">readme</a> <a href="/docs/guide.txt">guide</a></body></html>' > /usr/share/nginx/html/index.html \
 && mkdir -p /usr/share/nginx/html/docs && echo guide > /usr/share/nginx/html/docs/guide.txt \
 && printf 'lab:$apr1$lab$Bh4kVJT0FuqwZ5k9hGdCV0\n' > /etc/nginx/htpasswd
COPY site.conf /tmp/site.conf
RUN if [ "$AUTH" = on ]; then sed 's|#AUTH||' /tmp/site.conf; else cat /tmp/site.conf; fi > /etc/nginx/conf.d/default.conf
