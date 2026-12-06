--TEST--
ECDSA and RSA key transport without OpenSSL, in default and legacy mode, with automatic engine selection restored
--SKIPIF--
<?php if (! function_exists('proc_open')) die('skip proc_open() is not available'); ?>
--FILE--
<?php
/*
 * The operations run in a separate PHP process (no-openssl/operations.php)
 * because disable_functions can only be set at startup. With ext-openssl
 * loaded, its functions are disabled there; OpenSSL constants stay defined.
 * The no-openssl CI job runs this test with PHP built without ext-openssl.
 */
require __DIR__ . '/no-openssl/run-child.inc';
runWithoutOpenSsl('0');
runWithoutOpenSsl('1');
?>
--EXPECT--
OpenSSL functions: unavailable
mode: default
ecdsa p256 sha256: signData 64 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p256 sha256: document verified, changed document not verified (Reference validation failed)
ecdsa p256 sha384: signData 64 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p256 sha384: document verified, changed document not verified (Reference validation failed)
ecdsa p256 sha512: signData 64 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p256 sha512: document verified, changed document not verified (Reference validation failed)
ecdsa p384 sha384: signData 96 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p384 sha384: document verified, changed document not verified (Reference validation failed)
ecdsa p521 sha512: signData 132 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p521 sha512: document verified, changed document not verified (Reference validation failed)
rsa-oaep-mgf1p: encryptData 256 bytes, decryptData same key, altered ciphertext: Exception: Failure decrypting Data
rsa-oaep-mgf1p: document encrypted without OpenSSL
rsa-oaep: encryptData 256 bytes, decryptData same key, altered ciphertext: Exception: Failure decrypting Data
rsa-oaep: document encrypted without OpenSSL
rsa-1_5: encryptData 256 bytes, decryptData same key, altered ciphertext: different 32-byte key
rsa-1_5: document encrypted without OpenSSL
OpenSSL openssl-ecdsa-p256-sha256.xml: verified
OpenSSL openssl-ecdsa-p384-sha384.xml: verified
OpenSSL openssl-ecdsa-p521-sha512.xml: verified
OpenSSL openssl-rsa-oaep-mgf1p.xml: encrypted with OpenSSL
OpenSSL openssl-rsa-oaep.xml: encrypted with OpenSSL
OpenSSL openssl-rsa-1_5.xml: encrypted with OpenSSL
after operations: EC=NULL RSA=NULL
too long for the key: LengthException: Message too long, EC=NULL RSA=NULL
EC operation that throws: engine inside: 'PHP', after: EC=NULL RSA=NULL
EC nested call: engine inside 'PHP', after: EC=NULL RSA=NULL
RSA operation that throws: engine inside: 'PHP', after: EC=NULL RSA=NULL
RSA nested call: engine inside 'PHP', after: EC=NULL RSA=NULL
EC forced OpenSSL: signData phpseclib3\Exception\BadConfigurationException: Engine OpenSSL is forced but unsupported for ECDSA, verifySignature Exception: Cannot verify signature: Engine OpenSSL is forced but unsupported for ECDSA, after: EC='OpenSSL' RSA=NULL
EC forced PHP: signData 64 bytes, verifySignature 1, after: EC='PHP' RSA=NULL
RSA forced OpenSSL: encryptData phpseclib3\Exception\BadConfigurationException: Engine OpenSSL is forced but unavailable for RSA, decryptData Exception: Failure decrypting Data, after: EC=NULL RSA='OpenSSL'
RSA forced PHP: encryptData 256 bytes, decryptData same, after: EC=NULL RSA='PHP'
done: EC=NULL RSA=NULL
OpenSSL functions: unavailable
mode: legacy
ecdsa p256 sha256: signData 64 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p256 sha256: document verified, changed document not verified (Reference validation failed)
ecdsa p256 sha384: signData 64 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p256 sha384: document verified, changed document not verified (Reference validation failed)
ecdsa p256 sha512: signData 64 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p256 sha512: document verified, changed document not verified (Reference validation failed)
ecdsa p384 sha384: signData 96 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p384 sha384: document verified, changed document not verified (Reference validation failed)
ecdsa p521 sha512: signData 132 bytes, verifySignature 1, altered signature 0, altered data 0
ecdsa p521 sha512: document verified, changed document not verified (Reference validation failed)
rsa-oaep-mgf1p: encryptData 256 bytes, decryptData same key, altered ciphertext: Exception: Failure decrypting Data
rsa-oaep-mgf1p: document encrypted without OpenSSL
rsa-oaep: encryptData 256 bytes, decryptData same key, altered ciphertext: Exception: Failure decrypting Data
rsa-oaep: document encrypted without OpenSSL
rsa-1_5: encryptData 256 bytes, decryptData same key, altered ciphertext: different 32-byte key
rsa-1_5: document encrypted without OpenSSL
OpenSSL openssl-ecdsa-p256-sha256.xml: verified
OpenSSL openssl-ecdsa-p384-sha384.xml: verified
OpenSSL openssl-ecdsa-p521-sha512.xml: verified
OpenSSL openssl-rsa-oaep-mgf1p.xml: encrypted with OpenSSL
OpenSSL openssl-rsa-oaep.xml: encrypted with OpenSSL
OpenSSL openssl-rsa-1_5.xml: encrypted with OpenSSL
after operations: EC=NULL RSA=NULL
too long for the key: LengthException: Message too long, EC=NULL RSA=NULL
EC operation that throws: engine inside: 'PHP', after: EC=NULL RSA=NULL
EC nested call: engine inside 'PHP', after: EC=NULL RSA=NULL
RSA operation that throws: engine inside: 'PHP', after: EC=NULL RSA=NULL
RSA nested call: engine inside 'PHP', after: EC=NULL RSA=NULL
EC forced OpenSSL: signData phpseclib3\Exception\BadConfigurationException: Engine OpenSSL is forced but unsupported for ECDSA, verifySignature Exception: Cannot verify signature: Engine OpenSSL is forced but unsupported for ECDSA, after: EC='OpenSSL' RSA=NULL
EC forced PHP: signData 64 bytes, verifySignature 1, after: EC='PHP' RSA=NULL
RSA forced OpenSSL: encryptData phpseclib3\Exception\BadConfigurationException: Engine OpenSSL is forced but unavailable for RSA, decryptData Exception: Failure decrypting Data, after: EC=NULL RSA='OpenSSL'
RSA forced PHP: encryptData 256 bytes, decryptData same, after: EC=NULL RSA='PHP'
done: EC=NULL RSA=NULL
