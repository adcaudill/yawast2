#!/bin/sh
# Turns SAML sign-in on in both Zabbix databases (an IdP that isn't there:
# the bypass never reaches it), once each server has made its schema.
set -eu
cd "$(dirname "$0")"
for db in zabbix548 zabbix549; do
  # The config table's row, which the server's schema import adds late.
  until [ "$(docker compose exec -T mysql mysql -uroot -pzabbix-lab-only -N -e "SELECT COUNT(*) FROM $db.config" 2>/dev/null)" = 1 ]; do sleep 5; done
  docker compose exec -T mysql mysql -uroot -pzabbix-lab-only "$db" -e "UPDATE config SET saml_auth_enabled=1,
    saml_idp_entityid='https://idp.example.test/saml', saml_sso_url='https://idp.example.test/sso', saml_slo_url='',
    saml_username_attribute='uid', saml_sp_entityid='zabbix', saml_nameid_format='urn:oasis:names:tc:SAML:2.0:nameid-format:transient'"
  echo "SAML on in $db"
done
