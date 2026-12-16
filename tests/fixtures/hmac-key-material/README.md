# HMAC key material fixtures

These disposable fixtures were created for the HMAC encoding tests with
OpenSSL 3.5.7. They include RSA, P-256, Ed25519, X25519 and DSA keys, with
certificates where applicable. The encrypted PKCS#8 test password is
`disposable`. PBES2 is represented by PBKDF2 and scrypt fixtures.
The PHPTs construct the two MD2 cases as ASN.1 structures.

Run `sha256sum -c SHA256SUMS` from this directory to verify the fixture bytes.
