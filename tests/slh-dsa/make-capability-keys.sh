#!/usr/bin/env bash
# Generate temporary private-key controls with an OpenSSL 3.5.x CLI.
set -euo pipefail
umask 077
cd "$1"

openssl version | grep -E '^OpenSSL 3\.5\.[0-9]+([[:space:]]|$)'
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out private.pem
openssl pkcs8 -topk8 -nocrypt -in private.pem -outform DER -out private.der
openssl pkey -in private.pem -pubout -out public.pem
for format in PEM DER; do
  name="encrypted.${format,,}"
  openssl pkcs8 -topk8 -in private.pem -outform "$format" -v2 aes-256-cbc \
    -passout pass:xmlseclibs-capability-fixture -out "$name"
  openssl pkey -in "$name" -inform "$format" -passin pass:xmlseclibs-capability-fixture -pubout | cmp - public.pem
done
openssl pkey -in private.der -inform DER -pubout | cmp - public.pem
printf 'Ordinary-provider private key controls passed for SHA2-128s PEM and DER\n'
