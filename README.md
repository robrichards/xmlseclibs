#xmlseclibs 

xmlseclibs is a library written in PHP for working with XML Encryption and Signatures.

The author of xmlseclibs is Rob Richards.

# Branches
* master: 5.0.x (unreleased, planned December 2026); requires PHP version 8.3+
* 4.0: requires PHP version 8.0+
* 3.1: Added AES-GCM support requiring 7.1+
* 3.0: Removes mcrypt usage requiring 5.4+ (5.6.24+ recommended for security reasons)
* 2.0: Contains namespace support requiring 5.3+
* 1.4: Contains auto-loader support while also maintaining backwards compatiblity with the older 1.3 version using the xmlseclibs.php file. Supports PHP 5.2+

See [SECURITY.md](SECURITY.md) for supported versions and reporting instructions.

# Requirements

xmlseclibs requires PHP version 8.3 or greater and phpseclib 3.0.58 or later. OpenSSL is optional (phpseclib is used for crypto).

## Security notes

* Prefer the safe-by-default verifier `verifyDocument()` (see below). It requires a caller-supplied (pinned) key, never derives the key from the document's `KeyInfo`, enforces an algorithm allowlist for both the `SignatureMethod` and every `DigestMethod`, and only reports success when every reference validated. It checks the signature before reference lookup, reference canonicalization, or digest computation. It accepts only canonicalization and enveloped-signature transforms, and returns the validated nodes for you to operate on. A failed call leaves no validated nodes, including nodes from an earlier successful call on the same object.
* If you use the low-level primitives directly, `$objDSig->verify($key)` and `$objKey->verifySignature($data, $signature)` have three outcomes: `1` (verified), `0` (the signature does not match) and an `Exception` (verification could not be completed, for example a `SignatureValue` that is not valid Base64, or a key that is missing or of the wrong type). They return only the integers `1` or `0`; there is no `-1`. Keep checking with a strict comparison (`$objDSig->verify($key) === 1`). To treat every failure as an ordinary rejection, catch the exception at your verification boundary. See [Migrating verify() error handling](#migrating-verify-error-handling).
* After a successful `validateReference()`, `getValidatedNodes()` returns the reference target. That node may hold content outside the transformed data that was digested, so callers using XPath filtering must apply their own understanding of the transforms. Do not re-select assertions by Id from the whole document. A failed `validateReference()` or `verify()` leaves no validated nodes, including when an earlier reference in that call had already matched. A return of `1` from `verify()` leaves those nodes in place.
* Read element values with `textContent` rather than `firstChild` or `nodeValue`. Comments are excluded from the digest of same-document references.
* Do not trust a signing certificate from `KeyInfo` alone. Load and pin trusted keys yourself.
* Signature verification (`verifyDocument()` as well as `verify()` / `validateReference()`) accepts by default only SHA-256/384/512 digests and RSA-SHA-256/384/512 (and RSA-PSS) and ECDSA-SHA-256/384/512 signatures (`$objDSig->allowedSignatureAlgorithms` / `$objDSig->allowedDigestAlgorithms` default to `XMLSecurityDSig::DEFAULT_SIGNATURE_ALGORITHMS` / `DEFAULT_DIGEST_ALGORITHMS`). To accept SHA-1 (rsa-sha1, hmac-sha1 and sha1 digests), call `$objDSig->enableLegacyMode()` or widen the lists explicitly, e.g. `$objDSig->allowedSignatureAlgorithms[] = XMLSecurityKey::RSA_SHA1;` and `$objDSig->allowedDigestAlgorithms[] = XMLSecurityDSig::SHA1;`. DSA signatures are not supported. Both lists are always arrays: null is rejected with a `TypeError`, and an empty array allows no algorithm. `verify()`, `validateReference()` and `verifyDocument()` apply the same lists. Reserve `XMLSecurityDSig::SUPPORTED_SIGNATURE_ALGORITHMS` / `SUPPORTED_DIGEST_ALGORITHMS` for callers that deliberately want every supported algorithm in that category. See [Migrating null algorithm allowlists](#migrating-null-algorithm-allowlists) if you previously assigned null. Signing is unaffected. ECDSA keys are limited to the P-256, P-384 and P-521 curves (`XMLSecurityKey::EC_CURVE_OIDS`); to accept another curve, add it explicitly to `$objKey->allowedECCurves`.
* Prefer RSA-OAEP and AES-GCM for encryption. RSA-1.5 key transport is **denied by default** on decryption (Bleichenbacher risk); opt in with `$objenc->allowRSA15KeyTransport = true;` plus `$objenc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;` only for legacy interop. Key transport is restricted by default to RSA-OAEP (`$objenc->allowedKeyAlgorithms` defaults to `XMLSecEnc::DEFAULT_KEY_ALGORITHMS`); widen the list explicitly (`XMLSecEnc::SUPPORTED_KEY_ALGORITHMS` lists every supported algorithm). The lists are always arrays: null is rejected with a `TypeError`, and an empty array allows no algorithm. Symmetric data encryption (an EncryptedData whose EncryptionMethod is AES or 3DES) accepts only AES-GCM by default (`$objenc->allowedDataAlgorithms` defaults to `XMLSecEnc::DEFAULT_DATA_ALGORITHMS`). An EncryptedData encrypted directly with an RSA key-transport algorithm is governed by `allowedKeyAlgorithms` and `allowRSA15KeyTransport`, not `allowedDataAlgorithms`. AES-CBC and TripleDES-CBC require `$objenc->enableLegacyMode()` (adds `XMLSecEnc::LEGACY_DATA_ALGORITHMS`) or an explicit list. To accept every data-encryption algorithm, assign `XMLSecEnc::SUPPORTED_DATA_ALGORITHMS`. Encryption still uses the algorithm of the caller-supplied key. `encryptKey()` accepts only a key-transport algorithm (RSA-1.5, RSA-OAEP, RSA-OAEP-MGF1P). A symmetric key must be at least as long as its algorithm requires (AES-128: 16 bytes, AES-192: 24, AES-256: 32, TripleDES: 24, CBC and GCM); longer keys are truncated to that length.
* `verifyDocument()` checks the signature, then accepts only the canonicalization algorithms this library supports (c14n, c14n with comments, exclusive c14n, exclusive c14n with comments) and the enveloped-signature transform. Any other transform, including XPath, is rejected before it is applied. This holds in legacy mode. There is no setting that allows other transforms on this path.
* On the low-level path (`validateReference()`, `verify()`, `getValidatedNodes()`), XPath (`REC-xpath-19991116`) transforms are rejected unless `$objDSig->allowXPathTransforms` is true (`enableLegacyMode()` sets it). The node returned for a reference is the reference target and may hold content outside the transformed data that was digested.
* Only one XPath transform per reference is supported, when signing and when verifying. `$maxXPathTransforms` remains for compatibility and is effectively capped at 1; a lower value is still honored. `$maxXPathNamespaces` (default 20) still limits namespaces on that transform.
* `add509Cert(..., $isURL = true)` fetches over http/https only and rejects hosts that resolve to loopback/private/link-local/reserved/CGNAT addresses, with redirects disabled (SSRF hardening). `file://` is disabled unless you pass `array('allow_file_scheme' => true)` in `$options`. Only fetch certificates from trusted URLs — a small DNS-rebinding window remains.
* Decrypted XML containing a `DOCTYPE` is rejected to guard against entity-expansion / XXE. Always load untrusted *input* documents yourself with DTD/entity processing disabled.

* Documents carrying a `DOCTYPE` are rejected during signature verification (`locateSignature()` / `verifyDocument()`). This closes the entity-reference bypass in which an `Id="&e;"` attribute is resolved by `getAttribute()` but is invisible to the XPath reference lookup (a libxml2 hashing bug, the same root cause as CVE-2025-23369), causing `verify()` to validate a different node than the one your application reads. Set `$objDSig->forbidDoctype = false` only if you fully trust the document source and require DTD support.

* **Legacy interoperability (temporary):** if you must accept documents/peers that rely on pre-4.0 behaviour, call `$objDSig->enableLegacyMode()` and/or `$objenc->enableLegacyMode()` once after construction. That restores the interoperability settings in one place (DOCTYPE allowed on verify, XPath transforms allowed on the low-level verify path with at most one per reference, SHA-1 signature and digest algorithms accepted on verify, RSA-1.5 key transport allowed, AES-CBC and TripleDES-CBC data decryption allowed). It does **not** change the transforms `verifyDocument()` accepts, SignatureMethod/key binding, uniform decryption errors, or DOCTYPE rejection in *decrypted* XML. Prefer migrating peers and removing the call.

## 5.0.0 compatibility note

This release requires PHP 8.3 or later (4.0 required PHP 8.0 or later) and phpseclib 3.0.58 or later (4.0.2 required 3.0.57 or later).

Signing requires a signature key type (for example, `XMLSecurityKey::RSA_SHA256` or `XMLSecurityKey::ECDSA_SHA256`), not an encryption/key-transport type such as `RSA_1_5` or `RSA_OAEP`. `signData()` and `XMLSecurityDSig::sign()` now throw for this misuse, before emitting a SignatureMethod. `XMLSecurityDSig::verify()` throws for a non-signature key type as well. `verifySignature()` returns `0` for those key types. This also applies in legacy mode. Encryption/key transport is unchanged.


## Migrating null algorithm allowlists

Assigning or passing `null` for `$allowedSignatureAlgorithms`,
`$allowedDigestAlgorithms`, `$allowedKeyAlgorithms` or
`$allowedDataAlgorithms` (including the arguments of
`staticLocateKeyInfo()` and `fromEncryptedKeyElement()`) now throws a
`TypeError`. An empty array allows no algorithm. Choose the replacement
based on what the null assignment was for.

**`verifyDocument()`:** on a fresh instance, remove the assignment (the
properties already default to `DEFAULT_*`). To reset an already
configured instance, assign the corresponding `DEFAULT_*` constant:

```php
$dsig = new XMLSecurityDSig();
// Previously: $dsig->allowedSignatureAlgorithms = null;
// Previously: $dsig->allowedDigestAlgorithms = null;
$dsig->verifyDocument($key, $doc);

// Already configured:
$dsig->allowedSignatureAlgorithms = XMLSecurityDSig::DEFAULT_SIGNATURE_ALGORITHMS;
$dsig->allowedDigestAlgorithms = XMLSecurityDSig::DEFAULT_DIGEST_ALGORITHMS;
```

Do not switch a `verifyDocument()` caller from `null` to a `SUPPORTED_*`
constant. That broadens the policy to include SHA-1 and RIPEMD-160.

**Low-level verification or decryption:** list the algorithms the
integration requires, for example:

```php
$dsig->allowedSignatureAlgorithms[] = XMLSecurityKey::RSA_SHA1;
$dsig->allowedDigestAlgorithms[] = XMLSecurityDSig::SHA1;
$enc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
$enc->allowRSA15KeyTransport = true;
$enc->allowedDataAlgorithms[] = XMLSecurityKey::AES256_CBC;
```

Reserve `XMLSecurityDSig::SUPPORTED_SIGNATURE_ALGORITHMS`,
`SUPPORTED_DIGEST_ALGORITHMS`, `XMLSecEnc::SUPPORTED_KEY_ALGORITHMS` and
`SUPPORTED_DATA_ALGORITHMS` for callers that deliberately want every
supported algorithm in that category.

**Legacy mode:** a `null` assignment still needs an edit, even if the
next line calls `enableLegacyMode()`. For the standard legacy profile,
remove the null assignment and call `enableLegacyMode()` on the default
configuration:

```php
$dsig = new XMLSecurityDSig();
$dsig->enableLegacyMode();

$enc = new XMLSecEnc();
$enc->enableLegacyMode();
```

That call enables several compatibility settings at once:

- `XMLSecurityDSig::enableLegacyMode()` sets `forbidDoctype` to false
  (a DOCTYPE is allowed when locating a signature), sets
  `allowXPathTransforms` to true (XPath is allowed on the low-level
  verify path, at most one transform per reference), raises
  `$maxXPathTransforms` and `$maxXPathNamespaces`, and adds rsa-sha1
  and hmac-sha1 to `$allowedSignatureAlgorithms` and the sha1 digest to
  `$allowedDigestAlgorithms`.
- `XMLSecEnc::enableLegacyMode()` sets `allowRSA15KeyTransport` to
  true, adds RSA-1.5 to `$allowedKeyAlgorithms`, and adds AES-CBC and
  TripleDES-CBC (`LEGACY_DATA_ALGORITHMS`) to `$allowedDataAlgorithms`.

`verifyDocument()` still accepts only canonicalization and
enveloped-signature transforms. If only one additional algorithm is
needed, widen just that list instead of calling `enableLegacyMode()`.

**Subclasses:** redeclaring the public allowlist properties requires the
compatible `array` type. Otherwise-compatible overrides of
`staticLocateKeyInfo()` and `fromEncryptedKeyElement()` may keep a
`?array` or untyped parameter.

## Migrating verify() error handling

`XMLSecurityDSig::verify()` and `XMLSecurityKey::verifySignature()` now report three distinct outcomes:

| Outcome | Result |
| --- | --- |
| Verified | returns `1` |
| Signature mismatch | returns `0` |
| Verification could not be completed | throws an `Exception` |

Earlier versions returned `-1` for the third outcome. The return value is still an integer and is only ever `1` or `0`; it is not a `bool`. `verify()` throws if the supplied key's `verifySignature()` returns any other value.

Checks of the form `$objDSig->verify($key) === 1` keep working for valid and mismatched signatures. On a processing error that expression previously evaluated to false. It now throws before the comparison runs. This also affects callers that never checked for `-1`.

Processing errors include a `SignatureValue` that is not valid Base64, a key that has not been loaded or cannot be parsed, a key of the wrong type for the algorithm (for example an EC key used with an RSA algorithm, or private key material where a public key is required), and asymmetric key material used as an HMAC key. A key type that is not a signature key keeps its existing behavior: `verifySignature()` returns `0` and `verify()` throws.

If you need every verification failure to become an ordinary rejection, catch the exception at your verification boundary:

```php
try {
    $verified = ($objDSig->verify($objKey) === 1);
} catch (Exception $e) {
    $verified = false; // verification could not be completed
}
```

After a `0` result or an exception, `getValidatedNodes()` returns `null`, including when the same object had previously succeeded. The same verification return values and exception behavior apply in legacy mode.

## Breaking changes (3.1 → 5.0)

### Platform
- **PHP 8.3+ required as of 5.0** (4.0 required 8.0+; was 5.4+ before that)
- **`phpseclib/phpseclib` 3.0.57 or later required as of 4.0.2; 3.0.58 or later as of 5.0**; `ext-openssl` is now optional

### Signature verification
- **DOCTYPE rejected by default** during verification (`locateSignature` / `verifyDocument`). Opt out: `$dsig->forbidDoctype = false` or `enableLegacyMode()`
- **XPath Filtering Transforms rejected by default** on the low-level verify path. Opt in: `$dsig->allowXPathTransforms = true` or `enableLegacyMode()`. `verifyDocument()` rejects XPath and any transform other than canonicalization or enveloped-signature, including in legacy mode. Only one XPath transform per reference is supported when signing or verifying
- **XPath limits**: `$maxXPathTransforms` is effectively capped at 1 (a lower value is still honored). `$maxXPathNamespaces` defaults to 20 and is raised by `enableLegacyMode()`
- **Algorithm allowlists are always arrays**: `allowedSignatureAlgorithms`, `allowedDigestAlgorithms`, `allowedKeyAlgorithms` and `allowedDataAlgorithms` (and the matching arguments of `staticLocateKeyInfo()` / `fromEncryptedKeyElement()`) no longer accept `null`; it throws a `TypeError`. An empty array allows no algorithm. See [Migrating null algorithm allowlists](#migrating-null-algorithm-allowlists) for how to replace a previous `null` assignment, including `verifyDocument()`, low-level verification, decryption, `enableLegacyMode()` and subclasses
- **SHA-2 SignatureMethod/DigestMethod algorithms by default** (since 5.0): `allowedSignatureAlgorithms` / `allowedDigestAlgorithms` default to `XMLSecurityDSig::DEFAULT_SIGNATURE_ALGORITHMS` / `DEFAULT_DIGEST_ALGORITHMS` for `verify()`, `validateReference()` and `verifyDocument()`. SHA-1 (rsa-sha1, hmac-sha1, sha1 digest): `enableLegacyMode()` or add them to the lists. DSA signatures are not supported. RIPEMD-160 digests: add to the list. The lists are always arrays (null throws a `TypeError`, an empty array allows nothing) and are applied identically by `verify()`, `validateReference()` and `verifyDocument()`. Reserve `SUPPORTED_*` for a deliberate full list; see [Migrating null algorithm allowlists](#migrating-null-algorithm-allowlists). Signing unchanged
- **`verify()` always requires SignatureMethod === key algorithm**; mismatch throws (not restored by legacy mode)
- **HMAC keys cannot be loaded from certificates or asymmetric keys**
- **References fail closed**: unresolved, external, or duplicate-Id URIs throw; same-document only
- **Unknown CanonicalizationMethod rejected**
- **`verify()` and `verifySignature()` return only `1` or `0`**; a processing error throws instead of returning `-1` (see [Migrating verify() error handling](#migrating-verify-error-handling)). Keep checking `=== 1`

### Encryption / decryption
- **Key transport restricted to RSA-OAEP by default** (`allowedKeyAlgorithms = XMLSecEnc::DEFAULT_KEY_ALGORITHMS`, since 5.0). Widen the list explicitly (`XMLSecEnc::SUPPORTED_KEY_ALGORITHMS` lists every supported algorithm)
- **EncryptedKey must use RSA key transport** (RSA-1.5, RSA-OAEP, RSA-OAEP-MGF1P), independent of `allowedKeyAlgorithms`. `encryptKey()` rejects any other wrapping key before changing the document. AES/3DES `loadKey()` refuses certificates and PEM/DER key material and leaves the previous key in place. A symmetric key shorter than the algorithm requires is rejected (AES-128: 16 bytes, AES-192: 24, AES-256: 32, TripleDES: 24, CBC and GCM); longer keys are truncated to that length
- **RSA-1.5 key transport denied by default**. Opt in: `$enc->allowRSA15KeyTransport = true` and `$enc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5`, or `enableLegacyMode()`
- **Symmetric data decryption restricted to AES-GCM by default** (`allowedDataAlgorithms = XMLSecEnc::DEFAULT_DATA_ALGORITHMS`, since 5.0). This allowlist applies to an EncryptedData whose EncryptionMethod is AES or 3DES. An EncryptedData encrypted directly with an RSA key-transport algorithm is governed by `allowedKeyAlgorithms` and `allowRSA15KeyTransport`, not `allowedDataAlgorithms`. AES-CBC and TripleDES-CBC: `enableLegacyMode()` or add `LEGACY_DATA_ALGORITHMS`. The list is always an array (null throws a `TypeError`); `XMLSecEnc::SUPPORTED_DATA_ALGORITHMS` accepts every supported algorithm. `staticLocateKeyInfo()` and `XMLSecurityKey::fromEncryptedKeyElement()` accept `$allowedDataAlgorithms` and copy it onto the inner context; it does not affect decryption. Encryption of a caller-chosen algorithm is unchanged
- **Single decrypt error message**: `Failure decrypting Data` (do not branch on exception text). A symmetric key shorter than the algorithm requires uses that same message on decryption; encryption names the short key
- **DOCTYPE rejected in decrypted XML** (not restored by legacy mode)
- **EncryptedKey/RetrievalMethod depth capped**
- **ISO 10126 pad length validated** on CBC decrypt

### Certificate URL fetch (`add509Cert`)
- Only `http`/`https` by default; `file://` needs `['allow_file_scheme' => true]`
- Private/loopback/link-local/reserved/CGNAT targets rejected; redirects disabled

### API signature changes (defaults preserve most callers)
- `processTransforms(..., $signing = false)`
- `staticLocateKeyInfo(..., $depth = 0, $allowRSA15 = false, $allowedKeyAlgorithms = XMLSecEnc::DEFAULT_KEY_ALGORITHMS, $allowedDataAlgorithms = XMLSecEnc::DEFAULT_DATA_ALGORITHMS)`
- `fromEncryptedKeyElement(..., $depth = 0, $allowRSA15 = false, $allowedKeyAlgorithms = XMLSecEnc::DEFAULT_KEY_ALGORITHMS, $allowedDataAlgorithms = XMLSecEnc::DEFAULT_DATA_ALGORITHMS)`

`locateKeyInfo()` passes the instance's `allowRSA15KeyTransport`,
`allowedKeyAlgorithms` and `allowedDataAlgorithms` to every `EncryptedKey` it
resolves (embedded or via `RetrievalMethod`). `allowedKeyAlgorithms` is
enforced for that key. `allowedDataAlgorithms` is copied onto the key's
`encryptedCtx` and does not affect decryption. Callers of the static methods
pass them explicitly; when omitted, `$allowedKeyAlgorithms` defaults to
`XMLSecEnc::DEFAULT_KEY_ALGORITHMS` and `$allowedDataAlgorithms` defaults to
`XMLSecEnc::DEFAULT_DATA_ALGORITHMS`. Passing `null` for either argument throws a
`TypeError`. List the algorithms the integration requires, or see
[Migrating null algorithm allowlists](#migrating-null-algorithm-allowlists).

### Legacy mode
`$dsig->enableLegacyMode()` / `$enc->enableLegacyMode()` restores **DOCTYPE (verify), XPath transforms on the low-level verify path (at most one per reference), SHA-1 signature/digest algorithms (verify), RSA-1.5, and CBC data decryption** only (DSA signatures are not supported; on the signature side it adds rsa-sha1, hmac-sha1 and the sha1 digest to `allowedSignatureAlgorithms` / `allowedDigestAlgorithms`; on the encryption side it sets `allowRSA15KeyTransport`, adds RSA-1.5 to `allowedKeyAlgorithms`, and adds `LEGACY_DATA_ALGORITHMS` — AES-CBC and TripleDES-CBC — to `allowedDataAlgorithms`; assigning any of these lists afterwards replaces it, so call `enableLegacyMode()` after configuring them). A previous `null` assignment still needs an edit, even if the next line calls `enableLegacyMode()`; for the standard legacy profile, remove the assignment and call it on the default configuration. That call enables several compatibility settings at once, so if only one additional algorithm is needed, widen just that list instead. See [Migrating null algorithm allowlists](#migrating-null-algorithm-allowlists). It does **not** undo the transforms `verifyDocument()` accepts, algorithm/key binding, uniform decrypt errors, decrypted-XML DOCTYPE rejection, Reference fail-closed behavior, SSRF rules, or the PHP/phpseclib requirements.

**Migration tip:** Prefer `verifyDocument()` with a pinned key. Use legacy mode only while updating peers.

### Verifying a signature (recommended)

```php
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$doc = new DOMDocument();
$doc->load('./path/to/signed.xml');

// Pin the key/certificate you trust (do NOT read it from the document).
$objKey = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type' => 'public'));
$objKey->loadKey('./path/to/trusted-cert.pem', true, true);

$objDSig = new XMLSecurityDSig();
// If assertions use custom Id attributes (e.g. WS-Security), declare them first:
// $objDSig->idKeys = array('wsu:Id');
// $objDSig->idNS   = array('wsu' => 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd');

try {
    // Throws on any failure; returns the validated nodes on success.
    $validatedNodes = $objDSig->verifyDocument($objKey, $doc);
    // Operate ONLY on $validatedNodes from here on.
} catch (Exception $e) {
    // Verification failed - reject the message.
}
```

### Decrypting XML (recommended recipe)

xmlseclibs does not derive the decryption key from the document: you supply
your own private key, and the document's session key is unwrapped with it. The
recipe below covers the common `EncryptedKey` (key transport) + `EncryptedData`
(data) layout used by SAML and WS-Security, with the algorithm policy pinned.

```php
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$doc = new DOMDocument();
$doc->load('./path/to/encrypted.xml');

$objenc = new XMLSecEnc();

// Pin the algorithm policy:
//  - Key transport is restricted to RSA-OAEP by default
//    ($objenc->allowedKeyAlgorithms === XMLSecEnc::DEFAULT_KEY_ALGORITHMS).
//  - RSA-1.5 key transport is denied by default (Bleichenbacher); only
//    enable it if you must interoperate with a legacy peer:
// $objenc->allowRSA15KeyTransport = true;
// $objenc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
//  - Symmetric data encryption (EncryptedData with an AES or 3DES
//    EncryptionMethod) accepts AES-GCM by default
//    ($objenc->allowedDataAlgorithms === XMLSecEnc::DEFAULT_DATA_ALGORITHMS).
//    An EncryptedData encrypted directly with an RSA key-transport algorithm
//    is governed by allowedKeyAlgorithms and allowRSA15KeyTransport, not
//    allowedDataAlgorithms. AES-CBC and TripleDES-CBC, either:
// $objenc->enableLegacyMode();
//    or, without also enabling RSA-1.5 key transport:
// $objenc->allowedDataAlgorithms = array_merge(
//     XMLSecEnc::DEFAULT_DATA_ALGORITHMS,
//     XMLSecEnc::LEGACY_DATA_ALGORITHMS
// );

$encData = $objenc->locateEncryptedData($doc);
if (! $encData) {
    throw new Exception('Cannot locate EncryptedData');
}
$objenc->setNode($encData);
$objenc->type = $encData->getAttribute('Type');

// Resolve the session key. locateKey() reads the data algorithm from the
// document; locateKeyInfo() finds the EncryptedKey.
$objKey = $objenc->locateKey();
if (! $objKey) {
    throw new Exception('Unknown data encryption algorithm');
}

if ($objKeyInfo = $objenc->locateKeyInfo($objKey)) {
    if ($objKeyInfo->isEncrypted) {
        // Load YOUR trusted private key to unwrap the session key.
        $objKeyInfo->loadKey('./path/to/your-private-key.pem', true);
        $sessionKey = $objKeyInfo->encryptedCtx->decryptKey($objKeyInfo);
        $objKey->loadKey($sessionKey);
    }
}

// If the session key was supplied out-of-band (no EncryptedKey), load it here:
// if (empty($objKey->key)) { $objKey->loadKey($sharedSecretBytes); }

// Decrypted content is returned; a DOCTYPE in the plaintext is rejected.
$decrypted = $objenc->decryptNode($objKey, true);
```

If the recipient key is selected by `KeyName` (rather than an embedded
`EncryptedKey`), read `$objKeyInfo->name` and load the matching local private
key yourself before decrypting. Never treat key material from the document as
trusted.

### RSA-OAEP parameters and compatibility

`locateKey()` (including `EncryptedKey` resolution through `locateKeyInfo()`)
reads OAEP parameters only from the selected encrypted element's direct
`EncryptionMethod` child. Following
[XML Encryption 1.1 section 5.5.2](https://www.w3.org/TR/xmlenc-core1/#sec-RSA-OAEP):

* Both RSA-OAEP identifiers default to SHA-1 when `ds:DigestMethod` is absent.
* `RSA_OAEP` (`xmlenc11#rsa-oaep`) defaults to MGF1-SHA1 when `xenc11:MGF` is absent.
* `RSA_OAEP_MGF1P` (`rsa-oaep-mgf1p`) always uses MGF1-SHA1 and prohibits an MGF element.
* Digest and MGF hashes are independent. Supported hashes are SHA-1, SHA-224,
  SHA-256, SHA-384 and SHA-512, using their standard XML algorithm URIs.
* `xenc:OAEPparams` is a base64-encoded binary label; omission means an empty label.
  Invalid encodings, unsupported parameters and duplicate parameter elements throw.
* An `xenc:KeySize`, if present, must equal the RSA key modulus size in bits.
  It is accepted when it appears at most once and holds an xs:integer lexical
  form of a positive integer from 1 to 999999 (optional leading `+`, any
  leading zeros, surrounding whitespace). A mismatch fails decryption with
  `Failure decrypting Data`. When KeySize is absent, decryption is unchanged.
  Any other element in the `EncryptionMethod` is rejected.

Constructing `XMLSecurityKey::RSA_OAEP` yourself still selects
SHA-256/MGF1-SHA256, and constructing `RSA_OAEP_MGF1P` selects SHA-1/MGF1-SHA1.
These constructor defaults apply to **decryption as well as encryption**: they
are used whenever the key is not obtained from the document. A hand-built
`RSA_OAEP` private key passed to `decryptKey()` therefore expects SHA-256 and
cannot unwrap keys from senders that use the XML Encryption defaults
(SHA-1/MGF1-SHA1 with no `DigestMethod`/`MGF`), such as Shibboleth IdP.
For those senders either:

* resolve the key from the document with `locateKeyInfo()` (or
  `XMLSecurityKey::fromEncryptedKeyElement()`), load your private key into the
  returned key, and call `$key->encryptedCtx->decryptKey($key)`. The declared
  or default parameters are then applied; or
* call `setOAEPParameters()` on your hand-built key with the parameters you
  expect (no arguments selects the SHA-1/MGF1-SHA1 defaults).

To configure OAEP explicitly, before encryption or decryption:

```php
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$key = new XMLSecurityKey(XMLSecurityKey::RSA_OAEP, array('type' => 'public'));
$key->setOAEPParameters(
    XMLSecurityDSig::SHA256,
    'http://www.w3.org/2009/xmlenc11#mgf1sha1',
    'application-label' // Decoded bytes, not base64.
);
```

`setOAEPParameters()` with no arguments selects the specification defaults
(SHA-1/MGF1-SHA1, empty label). `getOAEPParameters()` returns the selected
`digest` and `mgf` URIs and decoded `label`, or `null` for non-OAEP keys.
These settings do not affect RSA-PSS signatures. `encryptKey()` and
`encryptNode()` serialize the parameters actually used, including explicit
SHA-256 declarations and any nonempty label.

**Previously generated ciphertext:** 4.0.0 through 4.0.2 could encrypt with
SHA-256/MGF1-SHA256 under `xmlenc11#rsa-oaep` while omitting the parameters.
That XML declares SHA-1 defaults and is nonconforming; it no longer decrypts
through specification-default key resolution. Regenerate it with explicit
parameters. For a controlled migration of known historical ciphertext only,
an application can explicitly configure the key with the known SHA-256
parameters using trusted out-of-band information. Do not rewrite incoming
signed XML or guess hashes by retrying decryption. There is no automatic
fallback; cryptographic failures retain the uniform `Failure decrypting Data`
message, and algorithm policies and RSA-1.5 restrictions remain in effect.


## How to Install

Install with [`composer.phar`](http://getcomposer.org).

```sh
php composer.phar require "robrichards/xmlseclibs"
```


## Use cases

xmlseclibs is being used in many different software.

* [SimpleSAMLPHP](https://github.com/simplesamlphp/simplesamlphp)
* [LightSAML](https://github.com/lightsaml/lightsaml)
* [OneLogin](https://github.com/onelogin/php-saml)

## Basic usage

The example below shows basic usage of xmlseclibs, with a SHA-256 signature.

```php
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

// Load the XML to be signed
$doc = new DOMDocument();
$doc->load('./path/to/file/tobesigned.xml');

// Create a new Security object 
$objDSig = new XMLSecurityDSig();
// Use the c14n exclusive canonicalization
$objDSig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
// Sign using SHA-256
$objDSig->addReference(
    $doc, 
    XMLSecurityDSig::SHA256, 
    array('http://www.w3.org/2000/09/xmldsig#enveloped-signature')
);

// Create a new (private) Security key
$objKey = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, array('type'=>'private'));
/*
If key has a passphrase, set it using
$objKey->passphrase = '<passphrase>';
*/
// Load the private key
$objKey->loadKey('./path/to/privatekey.pem', TRUE);

// Sign the XML file
$objDSig->sign($objKey);

// Add the associated public key to the signature
$objDSig->add509Cert(file_get_contents('./path/to/file/mycert.pem'));

// Append the signature to the XML
$objDSig->appendSignature($doc->documentElement);
// Save the signed XML
$doc->save('./path/to/signed.xml');
```

## How to Contribute

* [Open Issues](https://github.com/robrichards/xmlseclibs/issues)
* [Open Pull Requests](https://github.com/robrichards/xmlseclibs/pulls)

Mailing List: https://groups.google.com/forum/#!forum/xmlseclibs
