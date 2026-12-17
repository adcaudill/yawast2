#!/bin/sh
# The lab's certificates, made once into ./certs: a CA, the servers'
# certificate (localhost, 127.0.0.1, and the services' names), and a client
# certificate the CA signed, as PEM and as PKCS#12 (password lab-p12).
set -eu
cd /certs
[ -f client.p12 ] && exit 0
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=yawast lab CA" \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1,DNS:required,DNS:broken,DNS:optional,DNS:grpc\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile server.ext -out server.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=lab-client/O=yawast lab" -keyout client.key -out client.csr 2>/dev/null
printf 'extendedKeyUsage=clientAuth\n' > client.ext
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile client.ext -out client.pem 2>/dev/null
openssl pkcs12 -export -in client.pem -inkey client.key -certfile ca.pem -passout pass:lab-p12 -out client.p12
chmod 644 ./*
