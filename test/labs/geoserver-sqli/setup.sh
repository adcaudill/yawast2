#!/bin/sh
# Gives each GeoServer vulhub's PostGIS data store and feature type (a
# workspace "lab", store "pg", table "example" with a "name" string), over
# its REST API, once it is up.
AUTH="admin:geoserver"
for host in geoserver-2221 geoserver-2222; do
  base="http://$host:8080/geoserver/rest"
  db=$(echo "$host" | tr -d -)
  until [ "$(curl -s -o /dev/null -w '%{http_code}' -u "$AUTH" "$base/about/status")" = "200" ]; do sleep 3; done
  if [ "$(curl -s -o /dev/null -w '%{http_code}' -u "$AUTH" "$base/workspaces/lab")" = "200" ]; then continue; fi
  curl -s -u "$AUTH" -XPOST -H 'Content-Type: application/json' -d '{"workspace":{"name":"lab"}}' "$base/workspaces"
  curl -s -u "$AUTH" -XPOST -H 'Content-Type: application/json' \
    -d "{\"dataStore\":{\"name\":\"pg\",\"connectionParameters\":{\"host\":\"postgres\",\"port\":5432,\"database\":\"$db\",\"user\":\"postgres\",\"passwd\":\"lab-only\",\"dbtype\":\"postgis\"}}}" \
    "$base/workspaces/lab/datastores"
  curl -s -u "$AUTH" -XPOST -H 'Content-Type: application/json' \
    -d '{"featureType":{"name":"example","attributes":{"attribute":[{"name":"name","binding":"java.lang.String"}]}}}' \
    "$base/workspaces/lab/datastores/pg/featuretypes"
  echo "$host set up"
done
