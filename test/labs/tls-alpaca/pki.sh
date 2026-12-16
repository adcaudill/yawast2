#!/bin/sh
# A lab CA, and certificates from it: one for *.localtest.me (the site and
# its FTP servers share it) and one for another name (the IMAPS server);
# roots.json is the CA in yawast's trust store format (--trust-store).
set -e
[ -f /pki/roots.json ] && exit 0
apk add --no-cache openssl jq >/dev/null
cd /pki
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj "/CN=ALPACA Lab CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
for n in site other; do
  if [ $n = site ]; then san="DNS:*.localtest.me,DNS:localtest.me"; else san="DNS:mail.other.test"; fi
  openssl req -newkey rsa:2048 -nodes -keyout $n.key -out $n.csr -subj "/CN=$n" 2>/dev/null
  printf "subjectAltName=%s\nextendedKeyUsage=serverAuth\n" "$san" > $n.ext
  openssl x509 -req -in $n.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $n.pem -days 20 -extfile $n.ext 2>/dev/null
done
chmod 644 /pki/*
jq -n --rawfile pem ca.pem '[{name:"ALPACA Lab CA", owner:"lab", pem:$pem}]' > roots.json
