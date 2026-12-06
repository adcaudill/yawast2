# Pages that parse their query string with real libraries, served by nginx.
#   deparam-0.5.1  jquery-deparam 0.5.1 (CVE-2021-20087), via the query string
#   deparam-0.5.3  the latest jquery-deparam
#   urlsearch      the browser's URLSearchParams (no nesting): not affected
#   static         no parser at all
FROM node:22-alpine AS js
WORKDIR /js
RUN for p in jquery@3.7.1 jquery-deparam@0.5.1 jquery-deparam@0.5.3; do npm pack --silent "$p" >/dev/null; done \
 && for f in *.tgz; do mkdir -p "${f%.tgz}" && tar -xzf "$f" -C "${f%.tgz}"; done \
 && mkdir out \
 && cp jquery-3.7.1/package/dist/jquery.min.js out/jquery-3.7.1.min.js \
 && cp jquery-deparam-0.5.1/package/jquery-deparam.js out/jquery-deparam-0.5.1.js \
 && cp jquery-deparam-0.5.3/package/jquery-deparam.js out/jquery-deparam-0.5.3.js

FROM nginx:1.27-alpine
COPY --from=js /js/out/ /usr/share/nginx/html/js/
COPY site/ /usr/share/nginx/html/
