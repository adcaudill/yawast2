#!/bin/sh
# Makes one snapshot on each Grafana, signed in as admin (the image's
# default), once each answers.
set -e
for p in 10888 10889; do
  until curl -sf -o /dev/null "http://127.0.0.1:$p/api/health"; do sleep 3; done
  curl -sf -u admin:admin -H 'Content-Type: application/json' -X POST "http://127.0.0.1:$p/api/snapshots" \
    -d '{"dashboard":{"title":"lab snapshot","panels":[]},"expires":0}' >/dev/null
  echo "snapshot made on $p"
done
