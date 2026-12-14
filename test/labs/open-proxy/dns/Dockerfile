FROM alpine:3.20
RUN apk add --no-cache dnsmasq
CMD ["dnsmasq", "-k", "--no-resolv", "--no-hosts", "--log-queries", "--log-facility=-", \
     "--address=/example.com/172.31.41.12", "--address=/info.cern.ch/172.31.41.12", "--address=/app.lab/172.31.41.13", "--server=/oast.lab/172.31.41.10"]
