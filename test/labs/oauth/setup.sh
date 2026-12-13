#!/bin/sh
# Sets up the OAuth lab: Gitea's sign-in through Keycloak (an OpenID
# Connect auth source named "keycloak", for the realm's client "gitea").
set -e
cd "$(dirname "$0")"
until curl -s -o /dev/null http://127.0.0.1:9022/realms/shop/.well-known/openid-configuration; do sleep 2; done
until curl -s -o /dev/null http://127.0.0.1:9031/user/login; do sleep 2; done
docker compose exec -T -u git gitea gitea admin auth list | grep -q keycloak ||
  docker compose exec -T -u git gitea gitea admin auth add-oauth --name keycloak --provider openidConnect \
    --key gitea --secret lab-only-gitea-secret \
    --auto-discover-url http://127.0.0.1:9022/realms/shop/.well-known/openid-configuration >/dev/null
echo "keycloak: http://127.0.0.1:9022/realms/shop (alice / Alice-pass-12345)"
echo "grafana:  http://127.0.0.1:9030/  client grafana (strict)"
echo "gitea:    http://127.0.0.1:9031/  client gitea (a wildcard path)"
echo "proxy:    http://127.0.0.1:9032/  client proxy (any redirect URI)"
