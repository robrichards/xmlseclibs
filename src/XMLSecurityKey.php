<?php
namespace RobRichards\XMLSecLibs;

use DOMElement;
use Exception;
use RobRichards\XMLSecLibs\Internal\KeyTransportAlgorithms;
use RobRichards\XMLSecLibs\Internal\SLHDSA;
use RobRichards\XMLSecLibs\Internal\SLHDSAAlgorithms;
use phpseclib3\Crypt\AES;
use phpseclib3\Crypt\Common\AsymmetricKey;
use phpseclib3\Crypt\DSA;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\EC\Formats\Keys\PKCS8 as ECPKCS8Format;
use phpseclib3\Crypt\EC\PrivateKey as ECPrivateKey;
use phpseclib3\Crypt\EC\PublicKey as ECPublicKey;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Exception\NoKeyLoadedException;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\Formats\Keys\PKCS8 as PKCS8Format;
use phpseclib3\Crypt\RSA\PrivateKey as RSAPrivateKey;
use phpseclib3\Crypt\RSA\PublicKey as RSAPublicKey;
use phpseclib3\Crypt\TripleDES;
use phpseclib3\File\ASN1;
use phpseclib3\File\ASN1\Maps;
use phpseclib3\File\X509;

/**
 * xmlseclibs.php
 *
 * Copyright (c) 2007-2026, Robert Richards <rrichards@cdatazone.org>.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *
 *   * Neither the name of Robert Richards nor the names of his
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * @author    Robert Richards <rrichards@cdatazone.org>
 * @copyright 2007-2026 Robert Richards <rrichards@cdatazone.org>
 * @license   http://www.opensource.org/licenses/bsd-license.php  BSD License
 */

class XMLSecurityKey
{
    const TRIPLEDES_CBC = 'http://www.w3.org/2001/04/xmlenc#tripledes-cbc';
    const AES128_CBC = 'http://www.w3.org/2001/04/xmlenc#aes128-cbc';
    const AES192_CBC = 'http://www.w3.org/2001/04/xmlenc#aes192-cbc';
    const AES256_CBC = 'http://www.w3.org/2001/04/xmlenc#aes256-cbc';
    const AES128_GCM = 'http://www.w3.org/2009/xmlenc11#aes128-gcm';
    const AES192_GCM = 'http://www.w3.org/2009/xmlenc11#aes192-gcm';
    const AES256_GCM = 'http://www.w3.org/2009/xmlenc11#aes256-gcm';
    const RSA_1_5 = 'http://www.w3.org/2001/04/xmlenc#rsa-1_5';
    const RSA_OAEP_MGF1P = 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p';
    const RSA_OAEP = 'http://www.w3.org/2009/xmlenc11#rsa-oaep';
    const DSA_SHA1 = 'http://www.w3.org/2000/09/xmldsig#dsa-sha1';
    const RSA_SHA1 = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
    const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
    const RSA_SHA384 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384';
    const RSA_SHA512 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512';
    const ECDSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';
    const ECDSA_SHA384 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384';
    const ECDSA_SHA512 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512';
    const HMAC_SHA1 = 'http://www.w3.org/2000/09/xmldsig#hmac-sha1';
    const RSA_SHA256_MGF1 = 'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHA2_128S = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHA2_128F = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHA2_192S = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHA2_192F = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHA2_256S = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHA2_256F = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHAKE_128S = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHAKE_128F = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHAKE_192S = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192s';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHAKE_192F = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192f';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHAKE_256S = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256s';
    /** Provisional XML signature URI. Its value is subject to the xmlseclibs 5.1 URI freeze. */
    const SLH_DSA_SHAKE_256F = 'http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256f';
    const AUTHTAG_LENGTH = 16;

    /**
     * Substituted session-key length when RSA PKCS#1 v1.5 padding check fails
     * (RFC 3218 §2.3.2 Bleichenbacher countermeasure).
     */
    const RSA15_SESSION_KEY_SIZE = 32;

    /**
     * Generic decryption failure message.
     *
     * All decryption failures (bad padding, wrong key, cipher error, failed
     * RSA unwrap) must surface the same message so callers cannot build a
     * padding / ciphertext-validity oracle from distinguishable errors.
     */
    const DECRYPTION_FAILURE = 'Failure decrypting Data';

    /**
     * Stable prefix of the exception the built-in decryptData() throws when
     * XMLSecEnc::decryptNode() asks it to decrypt an EncryptedData encrypted
     * directly with an RSA-1.5 key (no EncryptedKey). The built-in key
     * implementation does not support that operation in any mode, including
     * enableLegacyMode(). Decrypting an RSA-1.5 EncryptedKey is not affected.
     */
    const DIRECT_RSA15_DECRYPTION_UNSUPPORTED =
        'Decrypting EncryptedData encrypted directly with RSA-1.5 is not supported by the built-in key implementation';

    /**
     * Default allowlist of named curves for ECDSA keys (sign, verify and
     * ECKeyValue), as phpseclib curve name => OID. See $allowedECCurves.
     */
    const EC_CURVE_OIDS = array(
        'secp256r1' => '1.2.840.10045.3.1.7',
        'secp384r1' => '1.3.132.0.34',
        'secp521r1' => '1.3.132.0.35',
    );

    /**
     * @var array{
     *     library?: string,
     *     cipher?: string,
     *     mode?: string,
     *     type?: string,
     *     method?: string,
     *     keysize?: int,
     *     blocksize?: int,
     *     ivsize?: int,
     *     padding?: int,
     *     digest?: string
     * }
     */
    private $cryptParams = array();

    /** Decryption context: the content of an EncryptedData encrypted directly with this key. */
    private const CONTEXT_DIRECT_DATA = 'direct-data';

    /** Decryption context: the CipherValue of an EncryptedKey. */
    private const CONTEXT_ENCRYPTED_KEY = 'encrypted-key';

    /**
     * The XML Encryption context of the current decryptData() dispatch:
     * CONTEXT_DIRECT_DATA or CONTEXT_ENCRYPTED_KEY while
     * decryptDirectEncryptedData() or decryptEncryptedKeyData() is
     * dispatching, null otherwise (a standalone decryptData() call). Each
     * dispatch sets its own context and restores the previous value, so a
     * nested operation on the same key sees its own context.
     * @var null|string
     */
    private $decryptionContext = null;

    private const OAEP_DIGEST_ALGORITHMS = array(
        'http://www.w3.org/2000/09/xmldsig#sha1' => 'sha1',
        'http://www.w3.org/2001/04/xmldsig-more#sha224' => 'sha224',
        'http://www.w3.org/2001/04/xmlenc#sha256' => 'sha256',
        'http://www.w3.org/2001/04/xmldsig-more#sha384' => 'sha384',
        'http://www.w3.org/2001/04/xmlenc#sha512' => 'sha512',
    );

    private const OAEP_MGF_ALGORITHMS = array(
        'http://www.w3.org/2009/xmlenc11#mgf1sha1' => 'sha1',
        'http://www.w3.org/2009/xmlenc11#mgf1sha224' => 'sha224',
        'http://www.w3.org/2009/xmlenc11#mgf1sha256' => 'sha256',
        'http://www.w3.org/2009/xmlenc11#mgf1sha384' => 'sha384',
        'http://www.w3.org/2009/xmlenc11#mgf1sha512' => 'sha512',
    );

    /** @var array{digest: string, mgf: string, label: string}|null */
    private $oaepParams = null;

    /**
     * RSA modulus size in bits declared by xenc:KeySize, when present.
     *
     * @var int|null
     */
    private $oaepKeySize = null;

    /**
     * Expected length in bytes of the key carried by an RSA-1.5 EncryptedKey,
     * from the data algorithm of the EncryptedData it belongs to. Null when
     * the data algorithm is not known. See setExpectedSessionKeySize().
     *
     * @var int|null
     */
    private $expectedSessionKeySize = null;

    /** @var int|string */
    public $type = 0;

    /** @var string|null */
    public $key = null;

    /** @var string  */
    public $passphrase = "";

    /** @var string|null */
    public $iv = null;

    /** @var string|null */
    public $name = null;

    /** @var mixed|null */
    public $keyChain = null;

    /** @var bool */
    public $isEncrypted = false;

    /** @var XMLSecEnc|null */
    public $encryptedCtx = null;

    /** @var mixed|null */
    public $guid = null;

    /**
     * Allowlist of named curves accepted for ECDSA keys, as phpseclib curve
     * name => OID (without the "urn:oid:" prefix).
     *
     * When null (the default), only EC_CURVE_OIDS (P-256, P-384 and P-521) are
     * accepted. Keys on any other curve are rejected when signing, verifying,
     * and reading or writing ECKeyValue. To accept another curve, add it
     * explicitly, e.g.
     * $objKey->allowedECCurves = XMLSecurityKey::EC_CURVE_OIDS + array('brainpoolP256r1' => '1.3.36.3.3.2.8.1.1.7');
     * Set it before loading the key from KeyInfo (XMLSecEnc::staticLocateKeyInfo()).
     *
     * @var array<string, string>|null
     */
    public $allowedECCurves = null;

    /**
     * This variable contains the certificate as a string if this key represents an X509-certificate.
     * If this key doesn't represent a certificate, this will be null.
     * @var string|null
     */
    private $x509Certificate = null;

    /**
     * This variable contains the certificate thumbprint if we have loaded an X509-certificate.
     * @var string|null
     */
    private $X509Thumbprint = null;

    /**
     * @param string $type
     * @param null|array{type?: string} $params
     * @throws Exception
     */
    public function __construct($type, $params=null)
    {
        if (SLHDSAAlgorithms::recognizes($type)) {
            if (! is_array($params) || ! in_array($params['type'] ?? null, ['private', 'public'], true)) {
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            }
            $this->cryptParams = [
                'library' => 'slh-dsa',
                'method' => $type,
                'type' => $params['type'],
            ];
            $this->type = $type;
            return;
        }
        switch ($type) {
            case (self::TRIPLEDES_CBC):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['cipher'] = 'tripledes';
                $this->cryptParams['mode'] = 'cbc';
                $this->cryptParams['type'] = 'symmetric';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmlenc#tripledes-cbc';
                $this->cryptParams['keysize'] = 24;
                $this->cryptParams['blocksize'] = 8;
                $this->cryptParams['ivsize'] = 8;
                break;
            case (self::AES128_CBC):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['cipher'] = 'aes';
                $this->cryptParams['mode'] = 'cbc';
                $this->cryptParams['type'] = 'symmetric';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmlenc#aes128-cbc';
                $this->cryptParams['keysize'] = 16;
                $this->cryptParams['blocksize'] = 16;
                $this->cryptParams['ivsize'] = 16;
                break;
            case (self::AES192_CBC):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['cipher'] = 'aes';
                $this->cryptParams['mode'] = 'cbc';
                $this->cryptParams['type'] = 'symmetric';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmlenc#aes192-cbc';
                $this->cryptParams['keysize'] = 24;
                $this->cryptParams['blocksize'] = 16;
                $this->cryptParams['ivsize'] = 16;
                break;
            case (self::AES256_CBC):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['cipher'] = 'aes';
                $this->cryptParams['mode'] = 'cbc';
                $this->cryptParams['type'] = 'symmetric';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmlenc#aes256-cbc';
                $this->cryptParams['keysize'] = 32;
                $this->cryptParams['blocksize'] = 16;
                $this->cryptParams['ivsize'] = 16;
                break;
            case (self::AES128_GCM):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['cipher'] = 'aes';
                $this->cryptParams['mode'] = 'gcm';
                $this->cryptParams['type'] = 'symmetric';
                $this->cryptParams['method'] = 'http://www.w3.org/2009/xmlenc11#aes128-gcm';
                $this->cryptParams['keysize'] = 16;
                $this->cryptParams['blocksize'] = 16;
                $this->cryptParams['ivsize'] = 12;
                break;
            case (self::AES192_GCM):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['cipher'] = 'aes';
                $this->cryptParams['mode'] = 'gcm';
                $this->cryptParams['type'] = 'symmetric';
                $this->cryptParams['method'] = 'http://www.w3.org/2009/xmlenc11#aes192-gcm';
                $this->cryptParams['keysize'] = 24;
                $this->cryptParams['blocksize'] = 16;
                $this->cryptParams['ivsize'] = 12;
                break;
            case (self::AES256_GCM):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['cipher'] = 'aes';
                $this->cryptParams['mode'] = 'gcm';
                $this->cryptParams['type'] = 'symmetric';
                $this->cryptParams['method'] = 'http://www.w3.org/2009/xmlenc11#aes256-gcm';
                $this->cryptParams['keysize'] = 32;
                $this->cryptParams['blocksize'] = 16;
                $this->cryptParams['ivsize'] = 12;
                break;
            case (self::RSA_1_5):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['padding'] = RSA::ENCRYPTION_PKCS1;
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmlenc#rsa-1_5';
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::RSA_OAEP_MGF1P):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['padding'] = RSA::ENCRYPTION_OAEP;
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p';
                $this->setOAEPParameters();
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::RSA_OAEP):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['padding'] = RSA::ENCRYPTION_OAEP;
                $this->cryptParams['method'] = 'http://www.w3.org/2009/xmlenc11#rsa-oaep';
                // Preserve programmatic encryption defaults; XML declares these explicitly.
                $this->setOAEPParameters(
                    'http://www.w3.org/2001/04/xmlenc#sha256',
                    'http://www.w3.org/2009/xmlenc11#mgf1sha256'
                );
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::RSA_SHA1):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['method'] = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
                $this->cryptParams['padding'] = RSA::SIGNATURE_PKCS1;
                $this->cryptParams['digest'] = 'sha1';
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::RSA_SHA256):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
                $this->cryptParams['padding'] = RSA::SIGNATURE_PKCS1;
                $this->cryptParams['digest'] = 'sha256';
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::RSA_SHA384):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384';
                $this->cryptParams['padding'] = RSA::SIGNATURE_PKCS1;
                $this->cryptParams['digest'] = 'sha384';
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::RSA_SHA512):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512';
                $this->cryptParams['padding'] = RSA::SIGNATURE_PKCS1;
                $this->cryptParams['digest'] = 'sha512';
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::ECDSA_SHA256):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';
                $this->cryptParams['digest'] = 'sha256';
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::ECDSA_SHA384):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384';
                $this->cryptParams['digest'] = 'sha384';
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::ECDSA_SHA512):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['method'] = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512';
                $this->cryptParams['digest'] = 'sha512';
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            case (self::HMAC_SHA1):
                $this->cryptParams['library'] = $type;
                $this->cryptParams['method'] = 'http://www.w3.org/2000/09/xmldsig#hmac-sha1';
                break;
            case (self::RSA_SHA256_MGF1):
                $this->cryptParams['library'] = 'phpseclib';
                $this->cryptParams['method'] = 'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1';
                $this->cryptParams['padding'] = RSA::SIGNATURE_PSS;
                $this->cryptParams['digest'] = 'sha256';
                if (is_array($params) && ! empty($params['type'])) {
                    if ($params['type'] == 'public' || $params['type'] == 'private') {
                        $this->cryptParams['type'] = $params['type'];
                        break;
                    }
                }
                throw new Exception('Certificate "type" (private/public) must be passed via parameters');
            default:
                throw new Exception('Invalid Key Type');
        }
        $this->type = $type;
    }

    /**
     * Configure OAEP using XML algorithm URIs and a decoded (binary) label.
     * Defaults here are the XML Encryption defaults, not the RSA_OAEP constructor defaults.
     */
    public function setOAEPParameters(
        string $digest = 'http://www.w3.org/2000/09/xmldsig#sha1',
        string $mgf = 'http://www.w3.org/2009/xmlenc11#mgf1sha1',
        string $label = ''
    ): void {
        $algorithm = $this->getAlgorithm();
        if ($algorithm !== self::RSA_OAEP && $algorithm !== self::RSA_OAEP_MGF1P) {
            throw new Exception('OAEP parameters require an RSA-OAEP key');
        }
        if (! isset(self::OAEP_DIGEST_ALGORITHMS[$digest])) {
            throw new Exception('Unsupported RSA-OAEP digest algorithm: '.$digest);
        }
        if (! isset(self::OAEP_MGF_ALGORITHMS[$mgf])) {
            throw new Exception('Unsupported RSA-OAEP MGF algorithm: '.$mgf);
        }
        if ($algorithm === self::RSA_OAEP_MGF1P && self::OAEP_MGF_ALGORITHMS[$mgf] !== 'sha1') {
            throw new Exception('rsa-oaep-mgf1p requires MGF1-SHA1');
        }
        $this->oaepParams = array('digest' => $digest, 'mgf' => $mgf, 'label' => $label);
    }

    /**
     * Record the normalized xenc:KeySize (RSA modulus size in bits).
     *
     * Compared with the loaded key before RSA decryption. Absent means no check.
     *
     * @throws Exception when the key is not an RSA-OAEP key
     */
    public function setOAEPKeySize(int $bits): void
    {
        $algorithm = $this->getAlgorithm();
        if ($algorithm !== self::RSA_OAEP && $algorithm !== self::RSA_OAEP_MGF1P) {
            throw new Exception('OAEP key size requires an RSA-OAEP key');
        }
        $this->oaepKeySize = $bits;
    }

    /** @return array{digest: string, mgf: string, label: string}|null */
    public function getOAEPParameters(): ?array
    {
        return $this->oaepParams;
    }

    /**
     * Retrieve the key size for the symmetric encryption algorithm..
     *
     * If the key size is unknown, or this isn't a symmetric encryption algorithm,
     * null is returned.
     *
     * @return int|null  The number of bytes in the key.
     */
    public function getSymmetricKeySize(): ?int
    {
        if (! isset($this->cryptParams['keysize'])) {
            return null;
        }
        return $this->cryptParams['keysize'];
    }

    /**
     * Set the length in bytes of the key that RSA-1.5 decryption with this key
     * is expected to return, normally the key size of the data algorithm of
     * the EncryptedData (getSymmetricKeySize() of that data key).
     *
     * XMLSecEnc::staticLocateKeyInfo() and XMLSecEnc::locateKeyInfo() set it
     * on the key they return for an RSA-1.5 EncryptedKey (embedded or
     * through a RetrievalMethod): from the base key passed to them when it
     * is a symmetric data key, or, when no base key is passed and the lookup
     * starts at an EncryptedData, from that EncryptedData's EncryptionMethod
     * if its algorithm is on the allowed data algorithms. A lookup that
     * starts at an EncryptedKey, and fromEncryptedKeyElement(), set no size;
     * callers that build an EncryptedKey key that way can call this before
     * XMLSecEnc::decryptKey(). The lookups set and check no size on an
     * RSA-OAEP EncryptedKey key.
     *
     * With a size set, built-in RSA-1.5 decryption returns the decrypted key
     * only when it has exactly that length, and otherwise returns random
     * bytes of that length. With no size set (null, the default), a decrypted
     * key of 16, 24 or 32 bytes is returned and anything else is replaced by
     * RSA15_SESSION_KEY_SIZE random bytes, as before. RSA-OAEP decryption and
     * subclasses that override decryptData() are not affected.
     *
     * Only the XML Encryption session key sizes are accepted: 16, 24 or 32
     * bytes (AES-128, AES-192 or TripleDES, AES-256), or null. Any other
     * value throws.
     *
     * @param int|null $bytes Expected key length in bytes, or null when unknown.
     * @throws Exception
     */
    public function setExpectedSessionKeySize(?int $bytes): void
    {
        if ($bytes !== null && ! self::isPlausibleSessionKeyLength($bytes)) {
            throw new Exception('Expected session key size must be 16, 24 or 32 bytes');
        }
        $this->expectedSessionKeySize = $bytes;
    }

    /**
     * The expected RSA-1.5 decrypted key length set by
     * setExpectedSessionKeySize(), or null when it is not known.
     *
     * @return int|null
     */
    public function getExpectedSessionKeySize(): ?int
    {
        return $this->expectedSessionKeySize;
    }

    /**
     * Generates a session key.
     * In case of using DES3-CBC the key is checked for a proper parity bits set.
     * @return string
     * @throws Exception
     */
    public function generateSessionKey(): string
    {
        if (!isset($this->cryptParams['keysize'])) {
            throw new Exception('Unknown key size for type "' . $this->type . '".');
        }
        $keysize = $this->cryptParams['keysize'];
        if ($keysize < 1) {
            throw new Exception('Unknown key size for type "' . $this->type . '".');
        }

        $key = random_bytes($keysize);

        if ($this->type === self::TRIPLEDES_CBC) {
            /* Make sure that the generated key has the proper parity bits set.
             * Mcrypt doesn't care about the parity bits, but others may care.
            */
            for ($i = 0; $i < strlen($key); $i++) {
                $byte = ord($key[$i]) & 0xfe;
                $parity = 1;
                for ($j = 1; $j < 8; $j++) {
                    $parity ^= ($byte >> $j) & 1;
                }
                $byte |= $parity;
                $key[$i] = chr($byte);
            }
        }

        $this->key = $key;
        return $key;
    }

    /**
     * Get the raw thumbprint of a certificate
     *
     * @param string $cert
     * @return null|string
     */
    public static function getRawThumbprint($cert)
    {

        $arCert = explode("\n", $cert);
        $data = '';
        $inData = false;

        foreach ($arCert AS $curData) {
            if (! $inData) {
                if (strncmp($curData, '-----BEGIN CERTIFICATE', 22) == 0) {
                    $inData = true;
                }
            } else {
                if (strncmp($curData, '-----END CERTIFICATE', 20) == 0) {
                    break;
                }
                $data .= trim($curData);
            }
        }

        if (! empty($data)) {
            return strtolower(sha1(base64_decode($data)));
        }

        return null;
    }

    /**
     * Loads the given key, or - with isFile set true - the key from the keyfile.
     *
     * @param string $key
     * @param bool $isFile
     * @param bool $isCert
     * @throws Exception
     */
    public function loadKey(#[\SensitiveParameter] $key, $isFile=false, $isCert = false): void
    {
        if ($this->isSLHDSA()) {
            if (! is_string($key)) {
                throw new \TypeError('SLH-DSA key material or file path must be a string');
            }
            if ($isCert) {
                throw new Exception('X.509 certificates are not yet supported for SLH-DSA keys');
            }
            $loadedKey = $isFile ? self::readSLHDSAKeyFile($key) : $key;
            $this->key = $loadedKey;
            $this->x509Certificate = null;
            $this->X509Thumbprint = null;
            return;
        }
        if ($isFile) {
            $fileContents = file_get_contents($key);
            if ($fileContents === false) {
                throw new Exception('Unable to read key from file');
            }
            $loadedKey = $fileContents;
        } else {
            $loadedKey = $key;
        }

        /*
         * Prevent signature key/algorithm confusion: an HMAC (shared-secret)
         * key must never be created from asymmetric material such as an X.509
         * certificate or a public/private key. Otherwise an attacker who can
         * choose the SignatureMethod (e.g. downgrading rsa-sha1 to hmac-sha1)
         * can forge signatures using that public material as the HMAC secret.
         *
         * Recognition is by parsing the bytes (PEM, DER, bare base64, and the
         * other encodings phpseclib accepts), not by looking for PEM armor.
         */
        if (($this->cryptParams['library'] ?? null) === self::HMAC_SHA1) {
            if ($isCert) {
                throw new Exception('An X.509 certificate cannot be used as an HMAC key');
            }
            if (is_string($loadedKey) && self::isAsymmetricKeyMaterial($loadedKey)) {
                throw new Exception('Asymmetric key material cannot be used as an HMAC key');
            }
        }

        /*
         * A symmetric (AES / 3DES) key is raw secret bytes. Refuse certificates,
         * and check values longer than the key size for PEM-armored keys and
         * other asymmetric encodings (DER, bare base64, ...). Values of at most
         * the key size (generated or unwrapped session keys) are not parsed:
         * they are too short to hold a key, so raw keys are unaffected, also
         * one whose bytes happen to contain the text "-----BEGIN".
         */
        if (($this->cryptParams['type'] ?? null) === 'symmetric') {
            if ($isCert) {
                throw new Exception('An X.509 certificate cannot be used as a symmetric key');
            }
            if (is_string($loadedKey)
                && strlen($loadedKey) > ($this->cryptParams['keysize'] ?? PHP_INT_MAX)
                && self::isAsymmetricKeyMaterial($loadedKey)) {
                throw new Exception('Asymmetric key material cannot be used as a symmetric key');
            }
        }

        $certificate = null;
        $thumbprint = null;
        if ($isCert) {
            $x509 = new X509();
            $certData = $x509->loadX509($loadedKey);
            if (! is_array($certData)) {
                throw new Exception('Unable to extract certificate');
            }
            $str_cert = $x509->saveX509($certData);
            $str_cert = self::requireString($str_cert, 'Unable to export certificate');
            $certificate = $str_cert;
            $loadedKey = $str_cert;
            $thumbprint = self::getRawThumbprint($loadedKey);
        }
        if (($this->cryptParams['type'] ?? null) === 'symmetric') {
            if (! isset($this->cryptParams['keysize'])) {
                throw new Exception('Unknown key size for type "' . $this->type . '".');
            }
            $keysize = $this->cryptParams['keysize'];
            if (strlen($loadedKey) < $keysize) {
                throw new Exception(self::DECRYPTION_FAILURE);
            }
            /* Overlong keys (e.g. RSA-unwrapped session keys) are truncated at use time. */
        }

        /* Assign only after every check has passed, so a rejection leaves the previous key in place. */
        $this->key = $loadedKey;
        $this->x509Certificate = $certificate;
        $this->X509Thumbprint = $thumbprint;
    }

    private static function readSLHDSAKeyFile(#[\SensitiveParameter] string $path): string
    {
        set_error_handler(static fn () => true, E_WARNING);
        try {
            $contents = file_get_contents($path);
        } catch (\Throwable) {
            throw new Exception('Unable to read key from file');
        } finally {
            restore_error_handler();
        }
        if ($contents === false) {
            throw new Exception('Unable to read key from file');
        }
        return $contents;
    }

    /**
     * Whether $key is asymmetric key material and therefore unsafe as an HMAC secret.
     *
     * Recognition does not depend on whether phpseclib can instantiate the
     * key's algorithm:
     *
     * - Any PEM-armored blob (`-----BEGIN`) is rejected, matching the original
     *   guard and covering algorithms the library does not support.
     * - Values that parse as a public/private key or X.509 certificate are
     *   rejected (PEM, DER, bare base64, and the other encodings phpseclib
     *   accepts).
     * - ASN.1 SubjectPublicKeyInfo and PKCS#8 / OneAsymmetricKey containers
     *   are recognized by structure alone, so unsupported standalone keys
     *   (e.g. SM2, Diffie–Hellman) are still rejected as DER or bare base64.
     * - Password-protected PKCS#8 is recognized as EncryptedPrivateKeyInfo
     *   without decrypting it. OpenSSL traditional encrypted PEM
     *   (Proc-Type / DEK-Info), OpenSSH private keys, and PuTTY key files are
     *   recognized from their defined headers.
     *
     * A failed parse is not key material. Arbitrary binary and base64 strings
     * that are not valid keys remain usable as HMAC secrets.
     *
     * @param string $key
     * @return bool
     */
    private static function isAsymmetricKeyMaterial(#[\SensitiveParameter] $key)
    {
        if ($key === '') {
            return false;
        }

        /*
         * Preserve the original PEM rejection. Algorithms phpseclib cannot
         * load still arrive as -----BEGIN PUBLIC KEY----- (and similar).
         */
        if (strpos($key, '-----BEGIN') !== false) {
            return true;
        }

        /*
         * Garbage input makes phpseclib's ASN.1 parser emit warnings.
         * Keep those from escaping loadKey() / verifySignature().
         */
        set_error_handler(static function () {
            return true;
        });
        try {
            if (self::parsesAsPublicKeyOrCertificate($key)) {
                return true;
            }

            try {
                PKCS8Format::extractEncryptionAlgorithm($key);
                return true;
            } catch (\Throwable $e) {
            }

            if (self::parsesAsAsn1KeyContainer($key)) {
                return true;
            }
        } finally {
            restore_error_handler();
        }

        if (self::isTraditionalEncryptedPem($key)
            || self::isOpenSshPrivateKey($key)
            || self::isPuttyKey($key)
        ) {
            return true;
        }

        return false;
    }

    /**
     * True when phpseclib can read $key as a public key, private key, or certificate.
     *
     * PublicKeyLoader tries EC, then RSA, then DSA, then X.509. Two failure
     * modes need extra work:
     *
     * 1. An error other than NoKeyLoadedException (phpseclib's ASN.1 parser
     *    can throw ValueError on garbage) aborts that sequence early. Each
     *    algorithm is tried on its own so a fault while inspecting one format
     *    cannot hide a key or certificate of another.
     * 2. NoKeyLoadedException after PublicKeyLoader has already tried X.509
     *    still happens when the certificate parses but its public-key
     *    algorithm is unsupported (e.g. X25519). PublicKeyLoader only returns
     *    success when getPublicKey() yields a usable key. A standalone
     *    X509::loadX509() check always runs after unsuccessful key loading so
     *    certificate recognition does not depend on algorithm support.
     *
     * @param string $key
     * @return bool
     */
    private static function parsesAsPublicKeyOrCertificate(#[\SensitiveParameter] $key)
    {
        try {
            PublicKeyLoader::load($key);
            return true;
        } catch (NoKeyLoadedException $e) {
            /* Fall through to the standalone X.509 check. */
        } catch (\Throwable $e) {
            foreach (array(EC::class, RSA::class, DSA::class) as $algorithm) {
                try {
                    $algorithm::load($key);
                    return true;
                } catch (\Throwable $ignored) {
                }
            }
        }

        try {
            $x509 = new X509();
            return is_array($x509->loadX509($key));
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * True when $key is an ASN.1 public- or private-key container, regardless
     * of whether the algorithm OID is supported.
     *
     * SubjectPublicKeyInfo covers SPKI public keys (including SM2 and
     * Diffie–Hellman). OneAsymmetricKey covers PKCS#8 private keys (v1 and
     * v2). AlgorithmIdentifiers are matched by structure; unknown OIDs still
     * parse.
     *
     * @param string $key
     * @return bool
     */
    private static function parsesAsAsn1KeyContainer(#[\SensitiveParameter] $key)
    {
        try {
            $ber = ASN1::extractBER($key);
            if ($ber === false) {
                $ber = $key;
            }
            $decoded = ASN1::decodeBER($ber);
            if (! $decoded) {
                return false;
            }

            if (is_array(ASN1::asn1map($decoded[0], Maps\SubjectPublicKeyInfo::MAP))) {
                return true;
            }
            if (is_array(ASN1::asn1map($decoded[0], Maps\OneAsymmetricKey::MAP))) {
                return true;
            }
        } catch (\Throwable $e) {
        }

        return false;
    }

    /**
     * OpenSSL traditional PEM encryption (RFC 1421 Proc-Type / DEK-Info).
     *
     * @param string $key
     * @return bool
     */
    private static function isTraditionalEncryptedPem(#[\SensitiveParameter] $key)
    {
        return preg_match('/(?:^|\R)Proc-Type:[ \t]*4,ENCRYPTED\b/i', $key) === 1
            && preg_match('/(?:^|\R)DEK-Info:[ \t]*\S+/i', $key) === 1;
    }

    /**
     * OpenSSH private key (unencrypted or bcrypt-encrypted), PEM or raw/base64.
     *
     * @param string $key
     * @return bool
     */
    private static function isOpenSshPrivateKey(#[\SensitiveParameter] $key)
    {
        $magic = "openssh-key-v1\0";
        if (strpos($key, $magic) !== false) {
            return true;
        }

        $compact = preg_replace('/-----(?:BEGIN|END) [^-]+-----|\s+/', '', $key);
        if (! is_string($compact) || preg_match('/^[A-Za-z0-9+\/=]+$/', $compact) !== 1) {
            return false;
        }
        $decoded = base64_decode($compact, true);
        return is_string($decoded) && strncmp($decoded, $magic, strlen($magic)) === 0;
    }

    /**
     * PuTTY private-key file (v2 or v3), encrypted or not.
     *
     * @param string $key
     * @return bool
     */
    private static function isPuttyKey(#[\SensitiveParameter] $key)
    {
        return strncmp(ltrim($key), 'PuTTY-User-Key-File-', 20) === 0;
    }

    /**
     * ISO 10126 Padding
     *
     * @param string $data
     * @param integer $blockSize
     * @throws Exception
     * @return string
     */
    private function padISO10126(#[\SensitiveParameter] $data, $blockSize)
    {
        if ($blockSize > 256) {
            throw new Exception('Block size higher than 256 not allowed');
        }
        $padChr = $blockSize - (strlen($data) % $blockSize);
        $pattern = chr($padChr);
        return $data . str_repeat($pattern, $padChr);
    }

    /**
     * Remove ISO 10126 Padding
     *
     * @param string $data
     * @return string
     * @throws Exception
     */
    private function unpadISO10126($data)
    {
        $len = strlen($data);
        if ($len === 0) {
            /*
             * Use a single, generic error for every decryption failure. Do not
             * reveal whether the padding (as opposed to the ciphertext) was the
             * cause: distinguishable padding errors turn unauthenticated CBC
             * decryption into a padding oracle (plaintext recovery).
             */
            throw new Exception(self::DECRYPTION_FAILURE);
        }
        $padLen = ord($data[$len - 1]);
        $blockSize = $this->cryptParams['blocksize'] ?? 16;
        if ($padLen < 1 || $padLen > $blockSize || $padLen > $len) {
            throw new Exception(self::DECRYPTION_FAILURE);
        }
        return substr($data, 0, -$padLen);
    }

    /**
     * Whether this key represents a symmetric (data-encryption) cipher rather
     * than an asymmetric (key-transport) algorithm.
     *
     * @return bool
     */
    public function isSymmetricCipher()
    {
        return ($this->cryptParams['type'] ?? null) === 'symmetric';
    }

    /**
     * @return AES|TripleDES
     * @throws Exception
     */
    private function createSymmetricCipher()
    {
        if (! is_string($this->key)) {
            throw new Exception('Symmetric key is not loaded');
        }
        if (! isset($this->cryptParams['cipher'], $this->cryptParams['mode'])) {
            throw new Exception('Unknown symmetric cipher');
        }
        if (! isset($this->cryptParams['keysize'])) {
            throw new Exception('Unknown key size for type "' . $this->type . '".');
        }
        $keysize = $this->cryptParams['keysize'];
        $key = $this->key;
        if (strlen($key) < $keysize) {
            throw new Exception(
                'Symmetric key is shorter than the ' . $keysize . ' bytes required for type "' . $this->type . '".'
            );
        }
        /* Truncate overlong keys to the algorithm size (legacy RSA-unwrapped keys). */
        if (strlen($key) > $keysize) {
            $key = substr($key, 0, $keysize);
        }
        $mode = $this->cryptParams['mode'];
        if ($this->cryptParams['cipher'] === 'aes') {
            $cipher = new AES($mode);
        } elseif ($this->cryptParams['cipher'] === 'tripledes') {
            $cipher = new TripleDES($mode);
        } else {
            throw new Exception('Unknown symmetric cipher');
        }
        $cipher->setKey($key);
        return $cipher;
    }

    /**
     * Encrypts the given data (string) using phpseclib
     *
     * @param string $data
     * @return string
     * @throws Exception
     */
    private function encryptSymmetric(#[\SensitiveParameter] $data)
    {
        if (! isset($this->cryptParams['ivsize'], $this->cryptParams['mode'])) {
            throw new Exception('Unknown symmetric cipher parameters');
        }
        $ivsize = $this->cryptParams['ivsize'];
        if ($ivsize < 1) {
            throw new Exception('Unknown IV size for type "' . $this->type . '".');
        }
        $this->iv = random_bytes($ivsize);
        $cipher = $this->createSymmetricCipher();
        $authTag = null;

        if ($this->cryptParams['mode'] === 'gcm') {
            $cipher->setNonce($this->iv);
            $encrypted = $cipher->encrypt($data);
            $authTag = $cipher->getTag(self::AUTHTAG_LENGTH);
        } else {
            if (! isset($this->cryptParams['blocksize'])) {
                throw new Exception('Unknown block size for type "' . $this->type . '".');
            }
            $data = $this->padISO10126($data, $this->cryptParams['blocksize']);
            $cipher->disablePadding();
            $cipher->setIV($this->iv);
            $encrypted = $cipher->encrypt($data);
        }

        $encrypted = self::requireString($encrypted, 'Failure encrypting Data (phpseclib symmetric)');
        return $this->iv . $encrypted . $authTag;
    }

    /**
     * Decrypts the given data (string) using phpseclib
     *
     * @param string $data
     * @return string
     * @throws Exception
     */
    private function decryptSymmetric($data)
    {
        if (! isset($this->cryptParams['ivsize'], $this->cryptParams['mode'])) {
            throw new Exception('Unknown symmetric cipher parameters');
        }

        /*
         * Catch every crypto/padding failure and rethrow the same generic
         * exception. Distinct phpseclib types/messages (LengthException,
         * BadDecryptionException, etc.) would otherwise form a ciphertext-
         * validity oracle.
         */
        try {
            $iv_length = $this->cryptParams['ivsize'];
            $this->iv = substr($data, 0, $iv_length);
            $data = substr($data, $iv_length);
            $cipher = $this->createSymmetricCipher();
            $authTag = null;

            if ($this->cryptParams['mode'] === 'gcm') {
                $offset = 0 - self::AUTHTAG_LENGTH;
                $authTag = substr($data, $offset);
                if (strlen($authTag) !== self::AUTHTAG_LENGTH) {
                    throw new Exception(self::DECRYPTION_FAILURE);
                }
                $data = substr($data, 0, $offset);
                $cipher->setNonce($this->iv);
                $cipher->setTag($authTag);
                $decrypted = $cipher->decrypt($data);
            } else {
                $cipher->disablePadding();
                $cipher->setIV($this->iv);
                $decrypted = $cipher->decrypt($data);
            }

            $decrypted = self::requireString($decrypted, self::DECRYPTION_FAILURE);
            return null !== $authTag ? $decrypted : $this->unpadISO10126($decrypted);
        } catch (\Throwable $e) {
            throw new Exception(self::DECRYPTION_FAILURE);
        }
    }

    /**
     * Ensure a crypto operation produced a string result.
     *
     * phpseclib PHPDocs often omit falsey failure modes (e.g. openssl_* returning
     * false); keep a runtime check without relying on those docs.
     *
     * @param mixed $value
     * @throws Exception
     */
    private static function requireString($value, string $message): string
    {
        if (! is_string($value)) {
            throw new Exception($message);
        }
        return $value;
    }

    /**
     * Apply padding / digest options to a phpseclib RSA key.
     *
     * @throws Exception
     */
    private function configureRSAKey(#[\SensitiveParameter] AsymmetricKey $key): RSA
    {
        if (! $key instanceof RSA) {
            throw new Exception('Expected an RSA key');
        }
        if (! isset($this->cryptParams['padding'])) {
            throw new Exception('RSA padding is not configured');
        }
        $configured = $key->withPadding($this->cryptParams['padding']);
        if (! $configured instanceof RSA) {
            throw new Exception('Expected an RSA key');
        }
        if (! empty($this->cryptParams['digest'])) {
            $configured = $configured->withHash($this->cryptParams['digest']);
            if (! $configured instanceof RSA) {
                throw new Exception('Expected an RSA key');
            }
            if ($this->cryptParams['padding'] === RSA::SIGNATURE_PSS) {
                $configured = $configured->withMGFHash($this->cryptParams['digest']);
                if (! $configured instanceof RSA) {
                    throw new Exception('Expected an RSA key');
                }
            }
        }
        if ($this->oaepParams !== null) {
            $configured = $configured
                ->withHash(self::OAEP_DIGEST_ALGORITHMS[$this->oaepParams['digest']])
                ->withMGFHash(self::OAEP_MGF_ALGORITHMS[$this->oaepParams['mgf']])
                ->withLabel($this->oaepParams['label']);
            if (! $configured instanceof RSA) {
                throw new Exception('Expected an RSA key');
            }
        }
        return $configured;
    }

    /**
     * Whether this key represents an ECDSA signature algorithm.
     *
     * @return bool
     */
    private function isECDSA()
    {
        return $this->type === self::ECDSA_SHA256
            || $this->type === self::ECDSA_SHA384
            || $this->type === self::ECDSA_SHA512;
    }

    /**
     * The curves accepted for ECDSA keys: $allowedECCurves, or EC_CURVE_OIDS
     * when it is not set.
     *
     * @return array<string, string>
     */
    private function getAllowedECCurves(): array
    {
        return is_array($this->allowedECCurves) ? $this->allowedECCurves : self::EC_CURVE_OIDS;
    }

    /**
     * Reject keys whose curve is not in the ECDSA curve allowlist.
     *
     * EdDSA and Montgomery keys are also EC instances in phpseclib but are not
     * valid ECDSA keys, so they are rejected even if they are allowlisted.
     *
     * @param mixed $curve Curve name (string), or array for explicit curve parameters
     * @throws Exception
     */
    private function assertAllowedECCurve($curve): void
    {
        if (! is_string($curve)
            || in_array($curve, array('Ed25519', 'Ed448', 'Curve25519', 'Curve448'), true)) {
            throw new Exception('ECDSA requires a key on a named prime curve');
        }
        if (! isset($this->getAllowedECCurves()[$curve])) {
            throw new Exception("EC curve is not allowed: '$curve'");
        }
    }

    /**
     * Apply digest and signature encoding options to a phpseclib EC key.
     *
     * XML Signature encodes ECDSA signatures as the concatenation r || s of
     * two integers, each as wide as the curve order (IEEE P1363), not as the
     * ASN.1 DER sequence produced by default.
     *
     * Only keys on an allowlisted curve are accepted (see $allowedECCurves).
     *
     * @throws Exception
     */
    private function configureECKey(#[\SensitiveParameter] AsymmetricKey $key): EC
    {
        if (! $key instanceof EC) {
            throw new Exception('Expected an EC key');
        }
        $this->assertAllowedECCurve($key->getCurve());
        if (empty($this->cryptParams['digest'])) {
            throw new Exception('ECDSA digest is not configured');
        }
        $configured = $key->withHash($this->cryptParams['digest']);
        if (! $configured instanceof EC) {
            throw new Exception('Expected an EC key');
        }
        $configured = $configured->withSignatureFormat('IEEE');
        if (! $configured instanceof EC) {
            throw new Exception('Expected an EC key');
        }
        return $configured;
    }

    /**
     * Encrypts the given data (string) using phpseclib.
     *
     * @param string $data
     * @return string|null
     * @throws Exception
     */
    public function encryptData(#[\SensitiveParameter] $data)
    {
        if ($this->isSLHDSA()) {
            throw new Exception('Unsupported key type for encryption');
        }
        if (($this->cryptParams['library'] ?? null) !== 'phpseclib') {
            return null;
        }
        if (! is_string($this->key)) {
            throw new Exception('Key is not loaded');
        }
        switch ($this->cryptParams['type'] ?? null) {
            case 'symmetric':
                return $this->encryptSymmetric($data);
            case 'public':
                $public = $this->configureRSAKey(PublicKeyLoader::load($this->key));
                if (! $public instanceof RSAPublicKey) {
                    throw new Exception('Expected an RSA public key');
                }
                try {
                    $encrypted = $public->encrypt($data);
                } catch (\LengthException $e) {
                    /* Raised by phpseclib when $data does not fit the modulus. A new
                     * exception keeps phpseclib's frames, which record $data, out of
                     * the trace. */
                    throw new \LengthException($e->getMessage());
                }
                return self::requireString($encrypted, 'Failure encrypting Data (phpseclib)');
            case 'private':
                throw new Exception('Encrypting with a private key is not supported');
            default:
                throw new Exception('Unsupported key type for encryption');
        }
    }

    /**
     * RSA private-key decryption with a PKCS#1 v1.5 padding-oracle countermeasure.
     *
     * On PKCS#1 v1.5 padding failure, or a decrypted key of the wrong length,
     * return random bytes of the expected session-key length (RFC 3218
     * §2.3.2), so a failed unwrap returns the same length as a successful one
     * and fails at the same later step. The expected length is
     * $expectedSessionKeySize when set, and otherwise RSA15_SESSION_KEY_SIZE
     * for any length other than 16, 24 or 32 bytes.
     *
     * For RSA-OAEP, any string phpseclib returns is the plaintext, including
     * an empty string for zero-byte content (for example an empty element
     * encrypted in Content mode). A failed OAEP decryption throws.
     *
     * @throws Exception
     */
    private function decryptPrivateRsa(#[\SensitiveParameter] RSAPrivateKey $private, string $data): string
    {
        $decrypted = false;
        try {
            $decrypted = $private->decrypt($data);
        } catch (\Throwable $e) {
            $decrypted = false;
        }
        if (($this->cryptParams['padding'] ?? null) === RSA::ENCRYPTION_PKCS1) {
            $expected = $this->expectedSessionKeySize;
            if ($expected !== null) {
                $valid = is_string($decrypted) && strlen($decrypted) === $expected;
                return $valid ? $decrypted : random_bytes($expected);
            }
            if (is_string($decrypted) && self::isPlausibleSessionKeyLength(strlen($decrypted))) {
                return $decrypted;
            }
            return random_bytes(self::RSA15_SESSION_KEY_SIZE);
        }
        if (is_string($decrypted)) {
            return $decrypted;
        }
        throw new Exception(self::DECRYPTION_FAILURE);
    }

    /**
     * Lengths used by XML Encryption session keys (AES-128/192/256, 3DES).
     */
    private static function isPlausibleSessionKeyLength(int $len): bool
    {
        return $len === 16 || $len === 24 || $len === 32;
    }

    /**
     * Load $this->key, with $this->passphrase when one is set.
     *
     * A key that cannot be read is reported with a new NoKeyLoadedException
     * raised here, with the same message, and a passphrase of the wrong type
     * with a new TypeError with the same message. The phpseclib call frames
     * are not carried over: their recorded arguments
     * (zend.exception_ignore_args=0) include the passphrase.
     *
     * @return AsymmetricKey
     * @throws NoKeyLoadedException
     */
    private function loadAsymmetricKey()
    {
        try {
            if ($this->passphrase !== '') {
                return PublicKeyLoader::load($this->key, $this->passphrase);
            }
            return PublicKeyLoader::load($this->key);
        } catch (NoKeyLoadedException $e) {
            throw new NoKeyLoadedException($e->getMessage());
        } catch (\TypeError $e) {
            /* A passphrase that is not a string (it is a public property) fails
             * inside phpseclib with a TypeError, whose frames record both
             * arguments. Same class and message, no phpseclib frames. */
            throw new \TypeError($e->getMessage());
        }
    }

    /**
     * Decrypts the given data (string) using phpseclib.
     *
     * Called through decryptDirectEncryptedData() with an RSA-1.5 key, this
     * is the built-in direct RSA-1.5 decryption path: every input that
     * reaches it gets the same capability error (a message starting with
     * DIRECT_RSA15_DECRYPTION_UNSUPPORTED) before key loading or RSA
     * decryption. Called directly or through decryptEncryptedKeyData(), its
     * behaviour is unchanged.
     *
     * @param string $data
     * @return string|null
     * @throws Exception
     */
    public function decryptData($data)
    {
        if ($this->isSLHDSA()) {
            throw new Exception('Unsupported key type for decryption');
        }
        if ($this->decryptionContext === self::CONTEXT_DIRECT_DATA && $this->getAlgorithm() === self::RSA_1_5) {
            throw new Exception(
                self::DIRECT_RSA15_DECRYPTION_UNSUPPORTED
                . '; encrypt the XML content with AES-GCM and wrap the AES key with RSA-OAEP in an EncryptedKey'
            );
        }
        if (($this->cryptParams['library'] ?? null) !== 'phpseclib') {
            return null;
        }
        if (! is_string($this->key)) {
            throw new Exception('Key is not loaded');
        }
        switch ($this->cryptParams['type'] ?? null) {
            case 'symmetric':
                return $this->decryptSymmetric($data);
            case 'public':
                throw new Exception('Decrypting with a public key is not supported');
            case 'private':
                $private = $this->loadAsymmetricKey();
                $private = $this->configureRSAKey($private);
                if (! $private instanceof RSAPrivateKey) {
                    throw new Exception('Expected an RSA private key');
                }
                /* xenc:KeySize, when present, must equal the modulus size in bits. */
                if ($this->oaepKeySize !== null && $private->getLength() !== $this->oaepKeySize) {
                    throw new Exception(self::DECRYPTION_FAILURE);
                }
                return $this->decryptPrivateRsa($private, $data);
            default:
                throw new Exception('Unsupported key type for decryption');
        }
    }

    /**
     * Decrypts the content of an EncryptedData encrypted directly with this
     * key (no EncryptedKey). XMLSecEnc::decryptNode() calls it for RSA-1.5
     * keys.
     *
     * The call is dispatched to decryptData(), so a provider override (a
     * subclass that overrides decryptData() and decrypts by other means) can
     * handle the operation itself; its result is used. Every input that
     * reaches the built-in direct RSA-1.5 decryption path, including through
     * parent::decryptData(), gets the same capability error
     * (DIRECT_RSA15_DECRYPTION_UNSUPPORTED) before key loading or RSA
     * decryption. Malformed XML or a missing CipherValue can still fail
     * earlier, in XMLSecEnc::decryptNode(). The direct-data context applies
     * only for the duration of this call; the previous context is restored
     * when the call returns or throws.
     *
     * @internal Called by XMLSecEnc::decryptNode().
     * @param string $data
     * @return string|null
     * @throws Exception
     */
    final public function decryptDirectEncryptedData($data)
    {
        return $this->decryptDataInContext($data, self::CONTEXT_DIRECT_DATA);
    }

    /**
     * Decrypts the CipherValue of an EncryptedKey with this key.
     * XMLSecEnc::decryptNode() calls it for RSA-1.5 keys.
     *
     * The call is dispatched to decryptData() in the EncryptedKey context, so
     * the built-in implementation decrypts it as a standalone decryptData()
     * call does, also when it runs inside another dispatch on the same key
     * (for example a provider override that decrypts an EncryptedKey with
     * this key while handling direct data). The previous context is restored
     * when the call returns or throws.
     *
     * @internal Called by XMLSecEnc::decryptNode().
     * @param string $data
     * @return string|null
     * @throws Exception
     */
    final public function decryptEncryptedKeyData($data)
    {
        return $this->decryptDataInContext($data, self::CONTEXT_ENCRYPTED_KEY);
    }

    /**
     * @param string $data
     * @param string $context CONTEXT_DIRECT_DATA or CONTEXT_ENCRYPTED_KEY
     * @return string|null
     * @throws Exception
     */
    private function decryptDataInContext($data, string $context)
    {
        $previous = $this->decryptionContext;
        $this->decryptionContext = $context;
        try {
            return $this->decryptData($data);
        } finally {
            $this->decryptionContext = $previous;
        }
    }

    /**
     * Reject encryption keys before using or emitting a signature algorithm.
     *
     * This is a capability check, not the verification policy allowlist: legacy
     * signature algorithms remain usable when explicitly selected by the caller.
     *
     * @throws Exception
     */
    public function assertSignatureKey(): void
    {
        $algorithm = $this->getAlgorithm();
        if ($this->isSLHDSA()) {
            if (($this->type ?? null) !== $this->cryptParams['method']) {
                throw new Exception('SLH-DSA key type does not match the configured algorithm');
            }
            return;
        }
        if ($this->type === $algorithm && in_array($algorithm, [
            self::RSA_SHA1,
            self::RSA_SHA256,
            self::RSA_SHA384,
            self::RSA_SHA512,
            self::RSA_SHA256_MGF1,
            self::ECDSA_SHA256,
            self::ECDSA_SHA384,
            self::ECDSA_SHA512,
            self::HMAC_SHA1,
        ], true)) {
            return;
        }
        throw new Exception(
            "Key type '" . $this->type . "' cannot be used for signatures; " .
            'use a signature key type such as XMLSecurityKey::RSA_SHA256 or XMLSecurityKey::HMAC_SHA1'
        );
    }

    /**
     * Signs the data (string) using the extension assigned to the type in the constructor.
     *
     * @param string $data
     * @return string
     * @throws Exception
     */
    public function signData($data)
    {
        $this->assertSignatureKey();
        if ($this->isSLHDSA()) {
            return $this->signSLHDSA($data);
        }
        if (! is_string($this->key)) {
            throw new Exception('Key is not loaded');
        }
        switch ($this->cryptParams['library'] ?? null) {
            case 'phpseclib':
                $private = $this->loadAsymmetricKey();
                if ($this->isECDSA()) {
                    $private = $this->configureECKey($private);
                    if (! $private instanceof ECPrivateKey) {
                        throw new Exception('Expected an EC private key');
                    }
                } else {
                    $private = $this->configureRSAKey($private);
                    if (! $private instanceof RSAPrivateKey) {
                        throw new Exception('Expected an RSA private key');
                    }
                }
                return self::requireString(
                    $private->sign($data),
                    'Failure Signing Data'
                );
            case (self::HMAC_SHA1):
                if (self::isAsymmetricKeyMaterial($this->key)) {
                    throw new Exception('Asymmetric key material cannot be used as an HMAC key');
                }
                return hash_hmac("sha1", $data, $this->key, true);
            default:
                throw new Exception('Unsupported key type for signing');
        }
    }

    /**
     * Verifies the data (string) against the given signature using the extension assigned to the type in the constructor.
     *
     * Returns an integer (never a bool):
     *  1 on successful signature verification,
     *  0 when the signature does not match, or the key is not a signature key.
     *
     * Throws an Exception when verification cannot be completed, for example
     * when the key is missing, cannot be loaded, or is of the wrong type for
     * the algorithm. An Exception is never reported as a return value.
     *
     * Existing strict checks such as "$obj->verifySignature(...) === 1" keep
     * working for valid and mismatched signatures. A processing error now
     * throws before the comparison runs.
     *
     * @param string $data
     * @param string $signature
     * @return int 1 or 0
     * @throws Exception when verification could not be completed
     */
    public function verifySignature($data, $signature)
    {
        // A non-signature key type is a failed verification, not a processing error.
        try {
            $this->assertSignatureKey();
        } catch (Exception $e) {
            return 0;
        }
        if ($this->isSLHDSA()) {
            return $this->verifySLHDSA($data, $signature);
        }
        switch ($this->cryptParams['library'] ?? null) {
            case 'phpseclib':
                if (! is_string($this->key)) {
                    throw new Exception('Cannot verify signature: no key has been loaded');
                }
                try {
                    if ($this->isECDSA()) {
                        $public = $this->configureECKey(PublicKeyLoader::load($this->key));
                    } else {
                        $public = $this->configureRSAKey(PublicKeyLoader::load($this->key));
                    }
                } catch (Exception $e) {
                    throw new Exception('Cannot verify signature: ' . $e->getMessage(), 0, $e);
                }
                if ($this->isECDSA()) {
                    if (! $public instanceof ECPublicKey) {
                        throw new Exception('Cannot verify signature: the key is not an EC public key');
                    }
                    /*
                     * r || s must not be wider than twice the curve size.
                     * Shorter values are accepted on purpose: some signers
                     * (e.g. Apache Santuario) strip leading zero bytes, so
                     * about 1 in 4 of their P-521 signatures are 130 bytes
                     * instead of 132. phpseclib splits the value in half.
                     */
                    $maxLength = 2 * (int) ceil($public->getLength() / 8);
                    if (strlen($signature) > $maxLength) {
                        return 0;
                    }
                } elseif (! $public instanceof RSAPublicKey) {
                    throw new Exception('Cannot verify signature: the key is not an RSA public key');
                }
                try {
                    $result = $public->verify($data, $signature);
                } catch (Exception $e) {
                    throw new Exception('Cannot verify signature: ' . $e->getMessage(), 0, $e);
                }
                return $result === true ? 1 : 0;
            case (self::HMAC_SHA1):
                /* Defense in depth against key/algorithm confusion: refuse to
                 * HMAC with asymmetric material even if it was assigned to
                 * $key without loadKey() (see loadKey()). */
                if (! is_string($this->key)) {
                    throw new Exception('Cannot verify signature: no HMAC key has been loaded');
                }
                if (self::isAsymmetricKeyMaterial($this->key)) {
                    throw new Exception('Asymmetric key material cannot be used as an HMAC key');
                }
                $expectedSignature = hash_hmac("sha1", $data, $this->key, true);
                return hash_equals($expectedSignature, $signature) ? 1 : 0;
        }
        throw new Exception('Unsupported key type for verification');
    }

    private function isSLHDSA(): bool
    {
        return ($this->cryptParams['library'] ?? null) === 'slh-dsa';
    }

    private static function requireSLHDSAPhp(): void
    {
        if (PHP_VERSION_ID < 80400) {
            throw new Exception('SLH-DSA requires PHP 8.4 or later');
        }
    }

    private static function isSLHDSAConvertible(#[\SensitiveParameter] $value): bool
    {
        return $value === null || is_scalar($value) || $value instanceof \Stringable;
    }

    private static function convertSLHDSAData(#[\SensitiveParameter] $data): string
    {
        if (! self::isSLHDSAConvertible($data)) {
            throw new \TypeError('SLH-DSA data must be convertible to a string');
        }
        return (string) $data;
    }

    private function signSLHDSA(#[\SensitiveParameter] $data): string
    {
        $material = $this->key ?? null;
        if (! is_string($material)) {
            throw new Exception('Key is not loaded');
        }
        if ($this->cryptParams['type'] !== 'private') {
            throw new Exception('Expected an SLH-DSA private key');
        }
        self::requireSLHDSAPhp();
        $passphrase = $this->passphrase ?? '';
        if (! self::isSLHDSAConvertible($passphrase)) {
            throw new \TypeError('SLH-DSA private key passphrase must be convertible to a string');
        }
        try {
            $password = (string) $passphrase;
        } catch (\Throwable) {
            throw new NoKeyLoadedException('Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime');
        }
        $handler = self::loadSLHDSAPrivate($this->cryptParams['method'], $material, $password);
        $message = self::convertSLHDSAData($data);
        try {
            return $handler->sign($message);
        } catch (\Throwable) {
            throw new Exception('Unable to sign data with SLH-DSA');
        }
    }

    private static function loadSLHDSAPrivate(
        string $uri,
        #[\SensitiveParameter] string $material,
        #[\SensitiveParameter] string $passphrase
    ): SLHDSA {
        $stage = null;
        try {
            return SLHDSA::loadPrivateKey($uri, $material, $passphrase, $stage);
        } catch (\Throwable $failure) {
            if ($stage === 'binding' && $failure instanceof \DomainException) {
                throw new Exception('SLH-DSA key does not match the configured algorithm');
            }
            if ($stage === 'other-family') {
                throw new Exception('Expected an SLH-DSA private key');
            }
            throw new NoKeyLoadedException('Unable to load SLH-DSA private key: check the key, passphrase and OpenSSL runtime');
        }
    }

    private static function loadSLHDSAPublic(string $uri, #[\SensitiveParameter] string $material): SLHDSA
    {
        $stage = null;
        try {
            return SLHDSA::loadPublicKey($uri, $material, $stage);
        } catch (\Throwable $failure) {
            if ($stage === 'input') {
                if ($failure instanceof \DomainException) {
                    throw new Exception('SLH-DSA key does not match the configured algorithm');
                }
                throw new Exception('Invalid SLH-DSA public key');
            }
            throw new Exception('Unable to load SLH-DSA public key with the current OpenSSL runtime');
        }
    }

    private function verifySLHDSA(#[\SensitiveParameter] $data, #[\SensitiveParameter] $signature): int
    {
        $material = $this->key ?? null;
        if (! is_string($material)) {
            throw new Exception('Cannot verify signature: no key has been loaded');
        }
        if ($this->cryptParams['type'] !== 'public') {
            throw new Exception('Cannot verify signature: the key is not an SLH-DSA public key');
        }
        self::requireSLHDSAPhp();
        $handler = self::loadSLHDSAPublic($this->cryptParams['method'], $material);
        $message = self::convertSLHDSAData($data);
        if (! is_string($signature)) {
            if ($signature === null || is_scalar($signature)) {
                return 0;
            }
            throw new \TypeError('SLH-DSA signature must be a string');
        }
        try {
            return $handler->verify($message, $signature);
        } catch (\Throwable) {
            throw new Exception('Cannot verify signature: SLH-DSA verification could not be completed');
        }
    }

    /**
     * @return string
     */
    public function getAlgorithm()
    {
        return $this->cryptParams['method'] ?? '';
    }

    /**
     *
     * @param int $type
     * @param string $string
     * @return null|string
     */
    public static function makeAsnSegment($type, $string)
    {
        switch ($type) {
            case 0x02:
                if ($string === '' || ord($string[0]) > 0x7f)
                    $string = chr(0).$string;
                break;
            case 0x03:
                $string = chr(0).$string;
                break;
        }

        $length = strlen($string);

        if ($length < 128) {
            $output = sprintf("%c%c%s", $type, $length, $string);
        } else if ($length < 0x0100) {
            $output = sprintf("%c%c%c%s", $type, 0x81, $length, $string);
        } else if ($length < 0x010000) {
            $output = sprintf("%c%c%c%c%s", $type, 0x82, $length / 0x0100, $length % 0x0100, $string);
        } else {
            $output = null;
        }
        return $output;
    }

    /**
     *
     * Hint: Modulus and Exponent must already be base64 decoded
     * @param string $modulus
     * @param string $exponent
     * @return string
     * @throws Exception
     */
    public static function convertRSA($modulus, $exponent)
    {
        if ($modulus === '' || $exponent === '') {
            throw new Exception('Unable to convert RSA key');
        }
        /* make an ASN publicKeyInfo */
        $exponentEncoding = self::makeAsnSegment(0x02, $exponent);
        $modulusEncoding = self::makeAsnSegment(0x02, $modulus);
        if ($exponentEncoding === null || $modulusEncoding === null) {
            throw new Exception('Unable to convert RSA key');
        }
        $sequenceEncoding = self::makeAsnSegment(0x30, $modulusEncoding.$exponentEncoding);
        if ($sequenceEncoding === null) {
            throw new Exception('Unable to convert RSA key');
        }
        $bitstringEncoding = self::makeAsnSegment(0x03, $sequenceEncoding);
        if ($bitstringEncoding === null) {
            throw new Exception('Unable to convert RSA key');
        }
        $rsaAlgorithmIdentifier = pack("H*", "300D06092A864886F70D0101010500");
        $publicKeyInfo = self::makeAsnSegment(0x30, $rsaAlgorithmIdentifier.$bitstringEncoding);
        if ($publicKeyInfo === null) {
            throw new Exception('Unable to convert RSA key');
        }

        /* encode the publicKeyInfo in base64 and add PEM brackets */
        $publicKeyInfoBase64 = base64_encode($publicKeyInfo);
        $encoding = "-----BEGIN PUBLIC KEY-----\n";
        $offset = 0;
        while ($segment = substr($publicKeyInfoBase64, $offset, 64)) {
            $encoding = $encoding.$segment."\n";
            $offset += 64;
        }
        return $encoding."-----END PUBLIC KEY-----\n";
    }

    /**
     * Convert the content of an ECKeyValue element to a PEM public key.
     *
     * Hint: the point must already be base64 decoded
     * @param string $curveOID Named curve OID, without the "urn:oid:" prefix
     * @param string $point Uncompressed EC point (0x04 || X || Y)
     * @param array<string, string>|null $allowedCurves Curve allowlist (phpseclib name => OID); null for EC_CURVE_OIDS
     * @return string
     * @throws Exception
     */
    public static function convertEC($curveOID, $point, $allowedCurves = null)
    {
        if (! is_array($allowedCurves)) {
            $allowedCurves = self::EC_CURVE_OIDS;
        }
        $curveName = array_search($curveOID, $allowedCurves, true);
        if (! is_string($curveName)
            || in_array($curveName, array('Ed25519', 'Ed448', 'Curve25519', 'Curve448'), true)) {
            throw new Exception('Unsupported ECKeyValue curve');
        }
        $curveClass = '\\phpseclib3\\Crypt\\EC\\Curves\\'.$curveName;
        if (! class_exists($curveClass)) {
            throw new Exception('Unsupported ECKeyValue curve');
        }
        $curve = new $curveClass();
        $pointLength = 1 + 2 * $curve->getLengthInBytes();
        if (strlen($point) !== $pointLength || $point[0] !== "\x04") {
            throw new Exception('Unable to convert EC key');
        }
        try {
            /* extractPoint() rejects points that are not on the curve. */
            $publicPoint = ECPKCS8Format::extractPoint("\0".$point, $curve);
            return ECPKCS8Format::savePublicKey($curve, $publicPoint)."\n";
        } catch (\Throwable $e) {
            throw new Exception('Unable to convert EC key');
        }
    }

    /**
     * Return the data needed to write an ECKeyValue element for this key.
     *
     * The key may be a certificate, a public key or a private key.
     *
     * @return array{oid: string, point: string} Named curve OID and uncompressed EC point
     * @throws Exception
     */
    public function getECPublicKeyData(): array
    {
        if (! is_string($this->key)) {
            throw new Exception('Key is not loaded');
        }
        $key = $this->loadAsymmetricKey();
        if ($key instanceof ECPrivateKey) {
            $key = $key->getPublicKey();
        }
        if (! $key instanceof ECPublicKey) {
            throw new Exception('Expected an EC key');
        }
        $curve = $key->getCurve();
        $this->assertAllowedECCurve($curve);
        return array(
            'oid' => $this->getAllowedECCurves()[$curve],
            'point' => $key->getEncodedCoordinates(),
        );
    }

    /**
     * @param mixed $parent
     */
    public function serializeKey($parent): void
    {

    }

    /**
     * Retrieve the X509 certificate this key represents.
     *
     * Will return the X509 certificate in PEM-format if this key represents
     * an X509 certificate.
     *
     * @return string|null The X509 certificate or null if this key doesn't represent an X509-certificate.
     */
    public function getX509Certificate(): ?string
    {
        return $this->x509Certificate;
    }

    /**
     * Get the thumbprint of this X509 certificate.
     *
     * Returns:
     *  The thumbprint as a lowercase 40-character hexadecimal number, or null
     *  if this isn't a X509 certificate.
     *
     *  @return string|null Lowercase 40-character hexadecimal number of thumbprint
     */
    public function getX509Thumbprint(): ?string
    {
        return $this->X509Thumbprint;
    }


    /**
     * Create key from an EncryptedKey-element.
     *
     * @param DOMElement $element The EncryptedKey-element.
     * @param int $depth
     * @param bool $allowRSA15
     * @param array<int, string> $allowedKeyAlgorithms Key-transport allowlist (see XMLSecEnc::$allowedKeyAlgorithms;
     *                                                 defaults to XMLSecEnc::DEFAULT_KEY_ALGORITHMS; null is a TypeError)
     * @param array<int, string> $allowedDataAlgorithms Copied onto the inner XMLSecEnc context
     *                                                 (defaults to XMLSecEnc::DEFAULT_DATA_ALGORITHMS).
     *                                                     It does not affect decryption.
     * @throws Exception
     *
     * @return XMLSecurityKey The new key.
     */
    public static function fromEncryptedKeyElement(
        DOMElement $element,
        int $depth = 0,
        bool $allowRSA15 = false,
        array $allowedKeyAlgorithms = XMLSecEnc::DEFAULT_KEY_ALGORITHMS,
        array $allowedDataAlgorithms = XMLSecEnc::DEFAULT_DATA_ALGORITHMS
    ): XMLSecurityKey {
        $objenc = new XMLSecEnc();
        $objenc->allowRSA15KeyTransport = $allowRSA15;
        $objenc->allowedKeyAlgorithms = $allowedKeyAlgorithms;
        $objenc->allowedDataAlgorithms = $allowedDataAlgorithms;
        $objenc->setNode($element);
        if (! $objKey = $objenc->locateKey()) {
            throw new Exception("Unable to locate algorithm for this Encrypted Key");
        }
        KeyTransportAlgorithms::assertAlgorithm($objKey);
        $objKey->isEncrypted = true;
        $objKey->encryptedCtx = $objenc;
        XMLSecEnc::staticLocateKeyInfo(
            $objKey, $element, $depth, $allowRSA15, $allowedKeyAlgorithms, $allowedDataAlgorithms
        );
        return $objKey;
    }

}
