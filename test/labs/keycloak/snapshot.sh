#!/bin/sh
# Prints the Keycloak lab's state, to compare before and after a scan:
# realms and their settings, clients (enabled, redirect URIs, secrets
# hashed), users (enabled, credentials, roles, groups), roles, groups,
# identity providers, required actions, authentication flows, components
# (keys, user federation), and the events settings.
cd "$(dirname "$0")"
q() { docker compose exec -T postgres psql -U keycloak -d keycloak -At -F ' ' -c "$1"; }
echo "## realms"
q "select name, enabled, registration_allowed, reset_password_allowed, ssl_required, login_theme, events_enabled, admin_events_enabled from realm order by name"
echo "## realm attributes"
q "select r.name, a.name, md5(coalesce(a.value,'')) from realm_attribute a join realm r on r.id=a.realm_id order by 1,2"
echo "## clients"
q "select r.name, c.client_id, c.enabled, c.public_client, md5(coalesce(c.secret,'')), c.root_url, c.base_url from client c join realm r on r.id=c.realm_id order by 1,2"
q "select c.client_id, u.value from redirect_uris u join client c on c.id=u.client_id order by 1,2"
echo "## users"
q "select r.name, u.username, u.enabled, u.email, (select count(*) from credential cr where cr.user_id=u.id), (select md5(string_agg(cr.secret_data, ',' order by cr.id)) from credential cr where cr.user_id=u.id) from user_entity u join realm r on r.id=u.realm_id order by 1,2"
q "select u.username, k.name from user_role_mapping m join user_entity u on u.id=m.user_id join keycloak_role k on k.id=m.role_id order by 1,2"
q "select u.username, g.name from user_group_membership m join user_entity u on u.id=m.user_id join keycloak_group g on g.id=m.group_id order by 1,2"
echo "## roles"
q "select r.name, k.name, md5(coalesce(k.description,'')) from keycloak_role k join realm r on r.id=k.realm where not k.client_role order by 1,2"
echo "## groups"
q "select r.name, g.name from keycloak_group g join realm r on r.id=g.realm_id order by 1,2"
echo "## identity providers"
q "select r.name, i.provider_alias, i.enabled from identity_provider i join realm r on r.id=i.realm_id order by 1,2"
echo "## required actions"
q "select r.name, a.alias, a.enabled, a.default_action from required_action_provider a join realm r on r.id=a.realm_id order by 1,2"
echo "## flows"
q "select r.name, f.alias, (select count(*) from authentication_execution e where e.flow_id=f.id), (select md5(string_agg(e.requirement::text||e.authenticator, ',' order by e.priority)) from authentication_execution e where e.flow_id=f.id) from authentication_flow f join realm r on r.id=f.realm_id order by 1,2"
echo "## components"
q "select r.name, c.provider_type, c.name, c.provider_id from component c join realm r on r.id=c.realm_id order by 1,2,3"
echo "## counts"
q "select (select count(*) from user_entity), (select count(*) from client), (select count(*) from keycloak_group)"
