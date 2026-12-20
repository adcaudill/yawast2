#!/bin/sh
# Installs JCE in each lab site, once Joomla has installed itself: 2.9.99.4
# and 2.9.99.5, from JCE's GitHub releases, with Joomla's CLI.
set -eu
cd "$(dirname "$0")"
for pair in "joomla-jce-4 29994 2.9.99.4" "joomla-jce-5 29995 2.9.99.5"; do
  set -- $pair
  until docker compose exec -T "$1" test -f /var/www/html/configuration.php 2>/dev/null; do sleep 5; done
  docker compose exec -T "$1" sh -c "curl -fsSL -o /tmp/jce.zip https://github.com/widgetfactory/jce/releases/download/$3/pkg_jce_$2.zip \
    && php cli/joomla.php extension:install --path=/tmp/jce.zip && rm -f /tmp/jce.zip" | tail -2
done
