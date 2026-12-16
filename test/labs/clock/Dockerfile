# Python's HTTP server under libfaketime: SKEW shifts the clock it sees
# (and writes into its Date headers); empty, the real clock. (A single
# process: nginx's workers lose the shift.)
FROM python:3.13-slim
RUN apt-get update -q && apt-get install -yq --no-install-recommends faketime && rm -rf /var/lib/apt/lists/* && \
    mkdir /srv/www && echo ok > /srv/www/index.html
ARG SKEW=""
ENV SKEW=${SKEW}
WORKDIR /srv/www
CMD ["sh", "-c", "if [ -n \"$SKEW\" ]; then exec faketime -f \"$SKEW\" python3 -m http.server 80; else exec python3 -m http.server 80; fi"]
