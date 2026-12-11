#!/bin/sh
# Seeds the Keycloak lab with its admin CLI: a realm "lab" with a client,
# a role, a group, and alice (Alice-pass-12345).
cd "$(dirname "$0")"
k() { docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh "$@"; }
k config credentials --server http://localhost:8080 --realm master --user scanadmin --password Scan-pass-12345 >/dev/null
k create realms -s realm=lab -s enabled=true -s displayName="Lab Realm" >/dev/null
k create clients -r lab -s clientId=lab-app -s enabled=true -s 'redirectUris=["http://127.0.0.1:9999/*"]' -s publicClient=false -s secret=lab-only-client-secret >/dev/null
k create roles -r lab -s name=lab-role -s description="Seeded role" >/dev/null
k create groups -r lab -s name=lab-group >/dev/null
k create users -r lab -s username=alice -s email=alice@example.com -s firstName=Alice -s lastName=Lab -s enabled=true -s emailVerified=true >/dev/null
k set-password -r lab --username alice --new-password Alice-pass-12345 >/dev/null
k add-roles -r lab --uusername alice --rolename lab-role >/dev/null
echo seeded
