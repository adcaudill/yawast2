#!/bin/sh
# Starts nothing: seeds the running Redmine lab once (see seed.rb).
cd "$(dirname "$0")" || exit 1
for i in $(seq 1 100); do curl -sf -o /dev/null http://127.0.0.1:8999/login && break; sleep 3; done
docker compose exec -T redmine bundle exec rails runner /seed.rb
