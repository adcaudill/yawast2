FROM httpd:2.4
ARG AUTH=off
RUN mkdir -p htdocs/webdav /usr/local/apache2/var && chown www-data htdocs/webdav /usr/local/apache2/var \
 && echo notes > htdocs/webdav/notes.txt \
 && printf '<html><body><h1>Team</h1><a href="/webdav/notes.txt">notes</a></body></html>' > htdocs/index.html \
 && sed -i 's|^#LoadModule dav_module|LoadModule dav_module|; s|^#LoadModule dav_fs_module|LoadModule dav_fs_module|; s|^#LoadModule dav_lock_module|LoadModule dav_lock_module|' conf/httpd.conf
COPY dav.conf conf/extra/lab-dav.conf
RUN if [ "$AUTH" = on ]; then sed -i 's|#AUTH||' conf/extra/lab-dav.conf; fi \
 && htpasswd -bc /usr/local/apache2/.htpasswd lab "$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
 && echo 'Include conf/extra/lab-dav.conf' >> conf/httpd.conf
