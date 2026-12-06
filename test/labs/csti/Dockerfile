# Pages that reflect ?name= (HTML-escaped, so braces survive) inside client-side
# templates: AngularJS and Vue, from npm, served locally.
FROM node:22-alpine AS js
WORKDIR /js
RUN for p in angular@1.8.3 angular@1.5.8 vue@2.7.16 vue@3.5.13; do npm pack --silent "$p" >/dev/null; done \
 && for f in *.tgz; do mkdir -p "${f%.tgz}" && tar -xzf "$f" -C "${f%.tgz}"; done \
 && mkdir out \
 && cp angular-1.8.3/package/angular.min.js out/angular-1.8.3.min.js \
 && cp angular-1.5.8/package/angular.min.js out/angular-1.5.8.min.js \
 && cp vue-2.7.16/package/dist/vue.min.js out/vue-2.7.16.min.js \
 && cp vue-3.5.13/package/dist/vue.global.prod.js out/vue-3.5.13.min.js

FROM php:8.4-apache
COPY --from=js /js/out/ /var/www/html/js/
COPY site/ /var/www/html/
