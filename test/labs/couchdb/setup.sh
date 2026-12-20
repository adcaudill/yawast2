#!/bin/sh
# Creates CouchDB's system databases (vulhub's init.sh): a single node
# answers without them, but _users is where sign-ups go.
set -e
until curl -s -m 5 "http://$COUCHDB/" >/dev/null; do sleep 2; done
for db in _users _replicator _global_changes; do
  curl -s -X PUT "http://admin:lab-only-password@$COUCHDB/$db" >/dev/null || true
done
