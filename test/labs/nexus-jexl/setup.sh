#!/bin/sh
# Stores one component in maven-releases (as admin, admin123 as these
# releases ship): the content selector preview needs an asset to answer
# for. A jar holding one text file.
set -e
until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://$NEXUS/")" = 200 ]; do sleep 5; done
cd /tmp
printf 'UEsDBBQAAAAAAAa3k11KyvQEFQAAABUAAAAHAAAAbGFiLnR4dHlhd2FzdCBsYWIgY29tcG9uZW50ClBLAQIUAxQAAAAAAAa3k11KyvQEFQAAABUAAAAHAAAAAAAAAAAAAACAAQAAAABsYWIudHh0UEsFBgAAAAABAAEANQAAADoAAAAAAA==' | base64 -d > lab.jar
until [ "$(curl -s -o /dev/null -w '%{http_code}' -u admin:admin123 -X POST "http://$NEXUS/service/rest/v1/components?repository=maven-releases" \
  -F maven2.groupId=org.yawast.lab -F maven2.artifactId=lab -F maven2.version=1.0 \
  -F maven2.asset1=@lab.jar -F maven2.asset1.extension=jar -F maven2.generate-pom=true)" -lt 300 ]; do sleep 5; done
