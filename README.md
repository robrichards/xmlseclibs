#xmlseclibs 

xmlseclibs is a library written in PHP for working with XML Encryption and Signatures.

The author of xmlseclibs is Rob Richards.


# ** v3 will transition to EOL on June 30, 2027 **

# Branches
Master is currently the only actively maintained branch.
* 3.2: Select fixes.
* 3.1: Reference validation fixes and opt-in XPath control.
* 3.0: Removes mcrypt usage requiring 5.4+ (5.6.24+ recommended for security reasons)
* 2.0: Contains namespace support requiring 5.3+
* 1.4: Contains auto-loader support while also maintaining backwards compatiblity with the older 1.3 version using the xmlseclibs.php file. Supports PHP 5.2+

# Requirements

xmlseclibs requires PHP version 5.4 or greater. **5.6.24+ recommended for security reasons**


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

## XPath transforms during reference validation

XPath 1.0 transforms are allowed by default. If your application does not need
them, set `$objDSig->allowXPathTransforms = false;` on the verifier before
validating references. Only the boolean `false` disables them. Parse values from
configuration or the environment as booleans before assigning them.

Subclasses that redeclare `$allowXPathTransforms` must keep it public, untyped,
and non-static for PHP to load the class. A redeclaration with a different
default changes the effective policy for that subclass.

When `$allowXPathTransforms` is `false` and reference validation reaches the
base class `processRefNode()` after URI resolution, the verifier throws
`\Exception` if an XML Signature `Transforms` element on the reference contains
an XML Signature `Transform` that declares
`http://www.w3.org/TR/1999/REC-xpath-19991116`. This also applies if the `XPath`
child is missing. Signing continues to support XPath. Overrides that skip the
base class validation path and callers that invoke `processTransforms()` directly
are responsible for their own transform policy.

Where the verification flow supports this ordering, authenticate `SignedInfo`
with a trusted key before processing references. Complete reference validation
before trusting the document. Authenticating `SignedInfo` alone does not bound
the resources needed to process references.

## Key transport algorithms when decrypting

`XMLSecEnc::locateKey()` reads the algorithm from the `Algorithm` attribute of an
`EncryptionMethod` element in the XML document, so the key transport or data
encryption algorithm used for decryption is selected by the document. The 3.x
releases do not restrict which algorithms are accepted.

If your application accepts only certain algorithms, check the declared
algorithm before decrypting and reject anything else:

```php
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$objenc = new XMLSecEnc();
$encData = $objenc->locateEncryptedData($doc);
$objenc->setNode($encData);

// Data encryption algorithm declared by EncryptedData
$objKey = $objenc->locateKey();

if ($objKeyInfo = $objenc->locateKeyInfo($objKey)) {
    if ($objKeyInfo->isEncrypted) {
        // Key transport algorithm declared by EncryptedKey
        $transportAlgorithm = $objKeyInfo->getAlgorithm();
        if ($transportAlgorithm !== XMLSecurityKey::RSA_OAEP_MGF1P) {
            throw new Exception('Unsupported key transport algorithm');
        }
        $objKeyInfo->loadKey('./path/to/privatekey.pem', true);
        $objKey->loadKey($objKeyInfo->encryptedCtx->decryptKey($objKeyInfo));
    }
}
```

Where both sides support it, prefer RSA-OAEP (`XMLSecurityKey::RSA_OAEP_MGF1P`,
`http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`, or `XMLSecurityKey::RSA_OAEP`)
over RSA PKCS#1 v1.5 (`XMLSecurityKey::RSA_1_5`), and agree on the exact
algorithm URI and OAEP parameters with the other party.

Some SAML libraries offer their own setting for the accepted key transport
algorithms, for example `blacklistedEncryptionAlgorithms` in
simplesamlphp/saml2 and `allowRSA15KeyTransport` in onelogin/php-saml 3.11.1.
Before enabling such a restriction, test key rollover with your application and
peer, and check assertion and NameID decryption separately if you use both.

Version 5.0.0 and later restrict key transport algorithms by default. If you can
upgrade, see the 5.0 README for the defaults and migration notes.

## How to Contribute

* [Open Issues](https://github.com/robrichards/xmlseclibs/issues)
* [Open Pull Requests](https://github.com/robrichards/xmlseclibs/pulls)

Mailing List: https://groups.google.com/forum/#!forum/xmlseclibs
