#!/bin/sh
# Installs the nopCommerce lab through its install page: PostgreSQL, the
# sample store, and the admin scan@example.com / Scan-pass-12345. Then
# registers alice@example.com / Alice-pass-12345 as a customer.
set -e
B=http://127.0.0.1:9007
J=$(mktemp)
tok=$(curl -s -c "$J" -b "$J" $B/install | grep -o 'name="__RequestVerificationToken" type="hidden" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"$//')
curl -s -c "$J" -b "$J" -o /dev/null -w 'install %{http_code}\n' --max-time 900 \
  --data-urlencode "__RequestVerificationToken=$tok" --data-urlencode "AdminEmail=scan@example.com" \
  --data-urlencode "AdminPassword=Scan-pass-12345" --data-urlencode "ConfirmPassword=Scan-pass-12345" \
  --data-urlencode "Country=US-en-US" --data-urlencode "language=en" --data-urlencode "InstallSampleData=true" \
  --data-urlencode "DataProvider=3" --data-urlencode "ConnectionStringRaw=false" --data-urlencode "ServerName=postgres" \
  --data-urlencode "DatabaseName=nop" --data-urlencode "Username=nop" --data-urlencode "Password=lab-only-db" \
  --data-urlencode "CreateDatabaseIfNotExists=false" --data-urlencode "IntegratedSecurity=false" \
  --data-urlencode "UseCustomCollation=false" --data-urlencode "SubscribeNewsletters=false" $B/install
# The app needs a restart to load the configuration the install wrote.
docker compose -f "$(dirname "$0")/compose.yaml" restart nop >/dev/null
for i in $(seq 1 60); do [ "$(curl -s -o /dev/null -w '%{http_code}' $B/)" = 200 ] && break; sleep 3; done
rm -f "$J"; J=$(mktemp)
tok=$(curl -s -c "$J" -b "$J" $B/register | grep -o 'name="__RequestVerificationToken" type="hidden" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"$//')
curl -s -c "$J" -b "$J" -o /dev/null -w 'register %{http_code}\n' --data-urlencode "__RequestVerificationToken=$tok" \
  --data-urlencode "FirstName=Alice" --data-urlencode "LastName=Lab" --data-urlencode "Email=alice@example.com" \
  --data-urlencode "Password=Alice-pass-12345" --data-urlencode "ConfirmPassword=Alice-pass-12345" $B/register
rm -f "$J"
