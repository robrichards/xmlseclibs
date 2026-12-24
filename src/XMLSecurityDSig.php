<?php
namespace RobRichards\XMLSecLibs;

use RobRichards\XMLSecLibs\Internal\SLHDSAAlgorithms;

use DOMAttr;
use DOMDocument;
use DOMElement;
use DOMNode;
use DOMXPath;
use Exception;
use phpseclib3\File\X509;
use RobRichards\XMLSecLibs\Utils\XPath as XPath;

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

class XMLSecurityDSig
{
    const XMLDSIGNS = 'http://www.w3.org/2000/09/xmldsig#';
    const XMLDSIG11NS = 'http://www.w3.org/2009/xmldsig11#';
    const SHA1 = 'http://www.w3.org/2000/09/xmldsig#sha1';
    const SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256';
    const SHA384 = 'http://www.w3.org/2001/04/xmldsig-more#sha384';
    const SHA512 = 'http://www.w3.org/2001/04/xmlenc#sha512';
    const RIPEMD160 = 'http://www.w3.org/2001/04/xmlenc#ripemd160';

    const C14N = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
    const C14N_COMMENTS = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments';
    const EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
    const EXC_C14N_COMMENTS = 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments';
    const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

    /**
     * Default value of $maxXPathTransforms.
     * Enforcement never applies more than one XPath transform per reference.
     */
    const MAX_XPATH_TRANSFORMS = 5;

    /** Default value of $maxSignedInfoNodes. */
    const MAX_SIGNEDINFO_NODES = 10000;

    /** Default value of $maxSignedInfoNamespaces. */
    const MAX_SIGNEDINFO_NAMESPACES = 1000;

    /**
     * Maximum size, in bytes, of a certificate response body downloaded over
     * http/https by add509Cert() and staticAdd509Cert(). A body of exactly
     * this size is accepted; a longer body is rejected with an Exception
     * before it is parsed and before KeyInfo is changed. The limit is applied
     * while the body is read, so it holds when the server sends no
     * Content-Length header. It does not apply to inline certificates or to
     * file:// sources enabled with $options['allow_file_scheme'].
     */
    const MAX_REMOTE_CERT_BYTES = 1048576;

    /** IANA IPv4 Special-Purpose Address Registry. */
    private const IANA_IPV4_SPECIAL = 'https://www.iana.org/assignments/iana-ipv4-special-registry/';

    /** IANA IPv4 Multicast Address Space Registry. */
    private const IANA_IPV4_MULTICAST = 'https://www.iana.org/assignments/multicast-addresses/';

    /** IANA IPv6 Special-Purpose Address Registry. */
    private const IANA_IPV6_SPECIAL = 'https://www.iana.org/assignments/iana-ipv6-special-registry/';

    /**
     * Destination-address table for IPv4 certificate URL fetches.
     *
     * Each entry is array(CIDR, allowed, registry name, reference, date
     * checked). The most specific matching entry decides; an address that
     * matches no entry is allowed. "allowed" follows the registry's
     * "Globally Reachable" column; entries without a value there (deprecated
     * blocks) are not allowed. Registry entries that are globally reachable
     * and are not inside a refused block need no entry (192.31.196.0/24,
     * 192.52.193.0/24, 192.175.48.0/24).
     */
    private const CERT_URL_IPV4_TABLE = array(
        array('0.0.0.0/8', false, '"This network"', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('0.0.0.0/32', false, '"This host on this network"', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('10.0.0.0/8', false, 'Private-Use', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('100.64.0.0/10', false, 'Shared Address Space', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('127.0.0.0/8', false, 'Loopback', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('169.254.0.0/16', false, 'Link Local', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('172.16.0.0/12', false, 'Private-Use', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.0.0.0/24', false, 'IETF Protocol Assignments', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.0.0.0/29', false, 'IPv4 Service Continuity Prefix', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.0.0.8/32', false, 'IPv4 dummy address', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.0.0.9/32', true, 'Port Control Protocol Anycast', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.0.0.10/32', true, 'Traversal Using Relays around NAT Anycast', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.0.0.170/32', false, 'NAT64/DNS64 Discovery', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.0.0.171/32', false, 'NAT64/DNS64 Discovery', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.0.2.0/24', false, 'Documentation (TEST-NET-1)', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.88.99.0/24', false, 'Deprecated (6to4 Relay Anycast)', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.88.99.2/32', false, '6a44-relay anycast address', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('192.168.0.0/16', false, 'Private-Use', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('198.18.0.0/15', false, 'Benchmarking', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('198.51.100.0/24', false, 'Documentation (TEST-NET-2)', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('203.0.113.0/24', false, 'Documentation (TEST-NET-3)', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('224.0.0.0/4', false, 'Multicast', self::IANA_IPV4_MULTICAST, '2026-11-28'),
        array('240.0.0.0/4', false, 'Reserved', self::IANA_IPV4_SPECIAL, '2026-11-28'),
        array('255.255.255.255/32', false, 'Limited Broadcast', self::IANA_IPV4_SPECIAL, '2026-11-28'),
    );

    /**
     * Destination-address table for IPv6 certificate URL fetches, applied
     * only inside 2000::/3 (see publicDialAddress()).
     *
     * Same entry layout and rules as CERT_URL_IPV4_TABLE. Registry entries
     * outside 2000::/3 (::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96,
     * 64:ff9b:1::/48, 100::/64, 100:0:0:1::/64, 5f00::/16, fc00::/7,
     * fe80::/10) are handled before this table and have no entry. 6to4
     * (2002::/16) and Teredo (2001::/32) have no "Globally Reachable" value
     * in the registry and are not allowed. 2620:4f:8000::/48 is globally
     * reachable and needs no entry.
     */
    private const CERT_URL_IPV6_TABLE = array(
        array('2001::/23', false, 'IETF Protocol Assignments', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001::/32', false, 'TEREDO', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:1::1/128', true, 'Port Control Protocol Anycast', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:1::2/128', true, 'Traversal Using Relays around NAT Anycast', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:1::3/128', true, 'DNS-SD Service Registration Protocol Anycast', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:2::/48', false, 'Benchmarking', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:3::/32', true, 'AMT', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:4:112::/48', true, 'AS112-v6', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:10::/28', false, 'Deprecated (previously ORCHID)', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:20::/28', true, 'ORCHIDv2', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:30::/28', true, 'Drone Remote ID Protocol Entity Tags (DETs) Prefix', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2001:db8::/32', false, 'Documentation', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('2002::/16', false, '6to4', self::IANA_IPV6_SPECIAL, '2026-11-28'),
        array('3fff::/20', false, 'Documentation', self::IANA_IPV6_SPECIAL, '2026-11-28'),
    );

    /** Additional lookups allowed after a CNAME-only answer. */
    private const CERT_URL_MAX_ALIAS_DEPTH = 8;

    /**
     * Internal test seam: replaces the A/AAAA lookup for certificate URL
     * fetches so tests can run without a network. The callable has the same
     * contract as dns_get_record($host, DNS_A | DNS_AAAA | DNS_CNAME): it returns an
     * array of records or false, and it is called once per name looked up
     * (the URL host, then each alias target). Not part of the public API;
     * may change or be removed without notice.
     *
     * @internal
     * @var null|callable function (string $host): array|false
     */
    private static $certUrlResolver = null;

    /** Default maximum namespaces allowed on a single XPath transform. */
    const MAX_XPATH_NAMESPACES = 20;

    /**
     * Default SignatureMethod allowlist ($allowedSignatureAlgorithms).
     * SHA-1 based signatures (rsa-sha1, hmac-sha1) are not included;
     * enableLegacyMode() adds them (see LEGACY_SIGNATURE_ALGORITHMS), or set
     * $allowedSignatureAlgorithms explicitly. DSA signatures are not supported.
     */
    const DEFAULT_SIGNATURE_ALGORITHMS = array(
        XMLSecurityKey::RSA_SHA256,
        XMLSecurityKey::RSA_SHA384,
        XMLSecurityKey::RSA_SHA512,
        XMLSecurityKey::RSA_SHA256_MGF1,
        XMLSecurityKey::ECDSA_SHA256,
        XMLSecurityKey::ECDSA_SHA384,
        XMLSecurityKey::ECDSA_SHA512,
    );

    /**
     * Default Reference DigestMethod allowlist ($allowedDigestAlgorithms).
     * SHA-1 and RIPEMD-160 are not included; enableLegacyMode() adds both
     * (see LEGACY_DIGEST_ALGORITHMS), or add them to the list explicitly.
     */
    const DEFAULT_DIGEST_ALGORITHMS = array(
        self::SHA256,
        self::SHA384,
        self::SHA512,
    );

    /** SignatureMethod algorithms enableLegacyMode() adds to $allowedSignatureAlgorithms. */
    const LEGACY_SIGNATURE_ALGORITHMS = array(
        XMLSecurityKey::RSA_SHA1,
        XMLSecurityKey::HMAC_SHA1,
    );

    /** DigestMethod algorithms enableLegacyMode() adds to $allowedDigestAlgorithms. */
    const LEGACY_DIGEST_ALGORITHMS = array(
        self::SHA1,
        self::RIPEMD160,
    );

    /**
     * Every SignatureMethod algorithm this library can verify. Assign it to
     * $allowedSignatureAlgorithms to accept all of them explicitly.
     */
    const SUPPORTED_SIGNATURE_ALGORITHMS = array(
        ...self::DEFAULT_SIGNATURE_ALGORITHMS,
        ...self::LEGACY_SIGNATURE_ALGORITHMS,
    );

    /**
     * Every Reference DigestMethod algorithm this library can compute. Assign
     * it to $allowedDigestAlgorithms to accept all of them explicitly.
     */
    const SUPPORTED_DIGEST_ALGORITHMS = array(
        ...self::DEFAULT_DIGEST_ALGORITHMS,
        ...self::LEGACY_DIGEST_ALGORITHMS,
    );

    const BASE_TEMPLATE = '<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
  <SignedInfo>
    <SignatureMethod />
  </SignedInfo>
</Signature>';

    const BASE_TEMPLATE_NOWS = '<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><SignatureMethod /></SignedInfo></Signature>';

    /** @var DOMElement|null */
    public $sigNode = null;

    /** @var array */
    public $idKeys = array();

    /** @var array */
    public $idNS = array();

    /**
     * Maximum XPath transforms allowed per Reference.
     *
     * Only one XPath transform per reference is supported, so a value above
     * 1 is treated as 1. A lower value is still honored. Defaults to
     * MAX_XPATH_TRANSFORMS.
     *
     * @var int
     */
    public $maxXPathTransforms = self::MAX_XPATH_TRANSFORMS;

    /**
     * Maximum namespaces allowed on a single XPath transform (DoS protection).
     * Defaults to MAX_XPATH_NAMESPACES; override for stricter or more relaxed limits.
     * @var int
     */
    public $maxXPathNamespaces = self::MAX_XPATH_NAMESPACES;

    /**
     * Maximum number of nodes in SignedInfo, checked before SignedInfo is
     * canonicalized when signing and when verifying.
     *
     * Counts SignedInfo itself, every descendant node (elements, text
     * including whitespace-only text, comments, CDATA sections and
     * processing instructions) and every ordinary attribute in that
     * subtree. Namespace declarations are not counted here; see
     * $maxSignedInfoNamespaces. A SignedInfo with exactly this many nodes is
     * accepted. Defaults to MAX_SIGNEDINFO_NODES. PHP_INT_MAX removes the
     * limit. enableLegacyMode() does not change it.
     *
     * @var int
     */
    public int $maxSignedInfoNodes = self::MAX_SIGNEDINFO_NODES;

    /**
     * Maximum number of namespace declarations on the start tags of
     * SignedInfo's ancestors, SignedInfo itself and every element below it,
     * checked before SignedInfo is canonicalized when signing and when
     * verifying.
     *
     * Every xmlns or xmlns:prefix declaration counts once, including a
     * redeclaration of a prefix that is already in scope. Exactly this many
     * declarations are accepted. Defaults to MAX_SIGNEDINFO_NAMESPACES.
     * PHP_INT_MAX removes the limit. enableLegacyMode() does not change it.
     *
     * @var int
     */
    public int $maxSignedInfoNamespaces = self::MAX_SIGNEDINFO_NAMESPACES;

    /**
     * Allow XPath (REC-xpath-19991116) transforms on the low-level verify path
     * (validateReference() and the verification half of processTransforms()).
     *
     * verifyDocument() does not consult this flag. It accepts only
     * canonicalization and enveloped-signature transforms, including when
     * legacy mode is enabled.
     *
     * When this is true, getValidatedNodes() still returns each reference
     * target. That node may hold content outside the transformed data that
     * was digested, so callers using XPath filtering must apply their own
     * understanding of the transforms. At most one XPath transform per
     * reference is supported. Signing accepts a caller-supplied XPath
     * transform subject to that same limit.
     *
     * @var bool
     */
    public $allowXPathTransforms = false;

    /**
     * Also accept a reference to the document element (URI="#id") whose
     * digest was computed the way versions before 5.0 computed it.
     *
     * Since 5.0 a reference to the document element digests only that
     * element. Earlier versions digested the whole document instead when no
     * processing instruction came before the document element, so a
     * processing instruction after the document element was part of the
     * digest. When this is true and such a reference does not match, the
     * reference is checked once more in that earlier form. This only matters
     * for a document element with no processing instruction before it and
     * at least one after it; for every other reference the two forms are
     * the same. The option affects verification only: signing, including in
     * legacy mode, always uses the 5.0 form.
     *
     * Defaults to false. enableLegacyMode() sets it to true.
     *
     * @var bool
     */
    public $acceptPre5RootElementDigests = false;

    /**
     * Set only while a reference is checked in the pre-5.0 document element
     * form (see $acceptPre5RootElementDigests).
     *
     * @var bool
     */
    private $canonicalizeRootElementAsDocument = false;

    /**
     * Allowlist of acceptable SignatureMethod algorithm URIs, enforced by
     * verify() (and therefore verifyDocument()).
     *
     * Defaults to DEFAULT_SIGNATURE_ALGORITHMS. enableLegacyMode() adds the
     * SHA-1 based algorithms; you can also add entries
     * (e.g. $dsig->allowedSignatureAlgorithms[] = XMLSecurityKey::RSA_SHA1)
     * or set your own list. The property is always an array: assigning null
     * throws a TypeError. An empty array allows no algorithm, so every
     * verification fails. To accept every supported algorithm, assign
     * SUPPORTED_SIGNATURE_ALGORITHMS. verify() and verifyDocument() apply
     * the same list. Signing is unaffected.
     *
     * @var array<int, string>
     */
    public array $allowedSignatureAlgorithms = self::DEFAULT_SIGNATURE_ALGORITHMS;

    /**
     * Allowlist of acceptable Reference DigestMethod algorithm URIs, enforced
     * by validateDigest() (and therefore validateReference()/verifyDocument()).
     *
     * Defaults to DEFAULT_DIGEST_ALGORITHMS. enableLegacyMode() adds SHA-1
     * and RIPEMD-160; set your own list to widen or narrow it. The property is always an
     * array: assigning null throws a TypeError. An empty array allows no
     * algorithm, so every reference validation fails. To accept every
     * supported algorithm, assign SUPPORTED_DIGEST_ALGORITHMS.
     * validateDigest() (and therefore validateReference() and
     * verifyDocument()) applies this list. Signing is unaffected.
     *
     * @var array<int, string>
     */
    public array $allowedDigestAlgorithms = self::DEFAULT_DIGEST_ALGORITHMS;

    /**
     * Reject documents that carry a DOCTYPE when locating a Signature.
     *
     * A DOCTYPE has no legitimate role in a signed XML document, but it enables
     * a class of signature-verification bypasses: entity references in ID
     * attributes (e.g. Id="&e;") are resolved by getAttribute() yet are
     * invisible to the XPath "//*[@Id=...]" reference lookup, due to a libxml2
     * hashing bug (same root cause as CVE-2025-23369). The signature then
     * validates against one node while the application reads another. Rejecting
     * any DOCTYPE closes this vector (and entity-expansion DoS) outright.
     *
     * Defaults to true (secure). Set to false ONLY if you fully trust the
     * document source and require DTD support.
     *
     * @var bool
     */
    public $forbidDoctype = true;

    /** @var string|null */
    protected $signedInfo = null;

    /** @var DOMXPath|null */
    protected $xPathCtx = null;

    /** @var string|null */
    protected $canonicalMethod = null;

    /** @var string */
    protected $prefix = '';

    /** @var string */
    protected $searchpfx = 'secdsig';

    /**
     * This variable contains an associative array of validated nodes.
     * @var array|null
     */
    protected $validatedNodes = null;

    /**
     * @param string $prefix
     * @param null|array $options Optional flags; use 'stripWhitespace' => true for a compact template
     */
    public function __construct($prefix='ds', $options=null)
    {
        $stripWhitespace = false;
        if (is_array($options)) {
            $stripWhitespace = !isset($options['stripWhitespace']) ? false : (bool) $options['stripWhitespace'];
        }
        $template = $stripWhitespace ? self::BASE_TEMPLATE_NOWS : self::BASE_TEMPLATE;
        
        if (! empty($prefix)) {
            $this->prefix = $prefix.':';
            $search = array("<S", "</S", "xmlns=");
            $replace = array("<$prefix:S", "</$prefix:S", "xmlns:$prefix=");
            $template = str_replace($search, $replace, $template);
        }
        $sigdoc = new DOMDocument();
        $sigdoc->loadXML($template);
        $this->sigNode = $sigdoc->documentElement;
    }

    /**
     * Set an Id attribute on the Signature element.
     *
     * @param string $id
     * @return $this
     */
    public function setSignatureId($id)
    {
        $this->sigNode->setAttribute('Id', $id);
        return $this;
    }

    /**
     * Restore pre-4.0 interoperability defaults for signature verification.
     *
     * Use this only when you must accept documents/peers that rely on
     * behaviours rejected by default (DOCTYPE, XPath transforms on the
     * low-level verify path, SHA-1 based SignatureMethod and DigestMethod
     * algorithms, RIPEMD-160 DigestMethod). verifyDocument() still accepts only canonicalization and
     * enveloped-signature transforms. $maxXPathTransforms is raised, but
     * only one XPath transform per reference is supported. Prefer migrating
     * peers and then removing the call.
     *
     * The SHA-1 algorithms are added to $allowedSignatureAlgorithms, and the
     * SHA-1 and RIPEMD-160 digests (LEGACY_DIGEST_ALGORITHMS) to
     * $allowedDigestAlgorithms, without duplicating entries already present.
     * Assigning a list afterwards replaces it, so call this after
     * configuring the lists.
     *
     * This does NOT weaken cryptographic checks that are always enforced in
     * 4.0 (SignatureMethod/key algorithm binding, hash_equals compares,
     * fail-closed Reference handling, unknown C14N rejection).
     *
     * @return $this
     */
    public function enableLegacyMode()
    {
        $this->forbidDoctype = false;
        $this->allowXPathTransforms = true;
        $this->acceptPre5RootElementDigests = true;
        $this->maxXPathTransforms = PHP_INT_MAX;
        $this->maxXPathNamespaces = PHP_INT_MAX;
        foreach (self::LEGACY_SIGNATURE_ALGORITHMS as $algorithm) {
            if (! in_array($algorithm, $this->allowedSignatureAlgorithms, true)) {
                $this->allowedSignatureAlgorithms[] = $algorithm;
            }
        }
        foreach (self::LEGACY_DIGEST_ALGORITHMS as $algorithm) {
            if (! in_array($algorithm, $this->allowedDigestAlgorithms, true)) {
                $this->allowedDigestAlgorithms[] = $algorithm;
            }
        }
        return $this;
    }

    /**
     * Reset the XPathObj to null
     */
    protected function resetXPathObj()
    {
        $this->xPathCtx = null;
    }

    /**
     * Returns the cached DOMXPath for sigNode's owner document, creating it if needed.
     *
     * @return DOMXPath|null
     */
    protected function getXPathObj()
    {
        if (empty($this->xPathCtx) && ! empty($this->sigNode)) {
            $xpath = new DOMXPath($this->sigNode->ownerDocument);
            $xpath->registerNamespace('secdsig', self::XMLDSIGNS);
            $this->xPathCtx = $xpath;
        }
        return $this->xPathCtx;
    }

    /**
     * Generate guid
     *
     * @param string $prefix Prefix to use for guid. defaults to pfx
     *
     * @return string The generated guid
     */
    public static function generateGUID($prefix='pfx')
    {
        $uuid = bin2hex(random_bytes(16));
        $guid = $prefix.substr($uuid, 0, 8)."-".
                substr($uuid, 8, 4)."-".
                substr($uuid, 12, 4)."-".
                substr($uuid, 16, 4)."-".
                substr($uuid, 20, 12);
        return $guid;
    }

    /**
     * Selects a Signature element for the verification calls that follow.
     *
     * Every call starts a new selection. The previously selected Signature,
     * its canonicalized SignedInfo, the XPath context and the nodes recorded
     * by validateReference() are cleared first, so a call that returns null
     * or throws leaves nothing from an earlier selection behind. The new
     * Signature is recorded only after the structural checks succeed. verify()
     * canonicalizes SignedInfo for the current selection when
     * canonicalizeSignedInfo() has not been called since this method ran.
     *
     * @param DOMNode $objDoc
     * @param int $pos
     * @return DOMElement|null
     */
    public function locateSignature($objDoc, $pos=0)
    {
        /* Drop the state of any previous selection, including its XPath context. */
        $this->resetVerificationState();
        $this->sigNode = null;

        if ($objDoc instanceof DOMDocument) {
            $doc = $objDoc;
        } else {
            $doc = $objDoc->ownerDocument;
        }
        if ($doc instanceof DOMDocument) {
            if ($this->forbidDoctype && $doc->doctype !== null) {
                throw new Exception('A DOCTYPE is not allowed in a document being verified');
            }
            $xpath = new DOMXPath($doc);
            $xpath->registerNamespace('secdsig', self::XMLDSIGNS);
            $query = ".//secdsig:Signature";
            $nodeset = $xpath->query($query, $objDoc, false);
            if ($nodeset === false) {
                $this->sigNode = null;
                return null;
            }
            $sigNode = $nodeset->item($pos);
            if (! $sigNode instanceof DOMElement) {
                $this->sigNode = null;
                return null;
            }
            $query = "./secdsig:SignedInfo";
            $nodeset = $xpath->query($query, $sigNode, false);
            if ($nodeset !== false && $nodeset->length > 1) {
                throw new Exception("Invalid structure - Too many SignedInfo elements found");
            }
            $this->sigNode = $sigNode;
            return $this->sigNode;
        }
        return null;
    }

    /**
     * @param string $name
     * @param null|string $value
     * @return DOMElement
     */
    public function createNewSignNode($name, $value=null)
    {
        $doc = $this->sigNode->ownerDocument;
        if (! is_null($value)) {
            $node = $doc->createElementNS(self::XMLDSIGNS, $this->prefix.$name, $value);
        } else {
            $node = $doc->createElementNS(self::XMLDSIGNS, $this->prefix.$name);
        }
        return $node;
    }

    /**
     * @param string $method
     * @throws Exception
     */
    public function setCanonicalMethod($method)
    {
        switch ($method) {
            case 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315':
            case 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments':
            case 'http://www.w3.org/2001/10/xml-exc-c14n#':
            case 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments':
                $this->canonicalMethod = $method;
                break;
            default:
                throw new Exception('Invalid Canonical Method');
        }
        if ($xpath = $this->getXPathObj()) {
            $query = './'.$this->searchpfx.':SignedInfo';
            $nodeset = $xpath->query($query, $this->sigNode, false);
            $sinfo = ($nodeset !== false) ? $nodeset->item(0) : null;
            if ($sinfo instanceof DOMElement) {
                $query = './'.$this->searchpfx.':CanonicalizationMethod';
                $nodeset = $xpath->query($query, $sinfo, false);
                $canonNode = ($nodeset !== false) ? $nodeset->item(0) : null;
                if (! $canonNode instanceof DOMElement) {
                    $canonNode = $this->createNewSignNode('CanonicalizationMethod');
                    $sinfo->insertBefore($canonNode, $sinfo->firstChild);
                }
                $canonNode->setAttribute('Algorithm', $this->canonicalMethod);
            }
        }
    }

    /**
     * @param DOMNode $node
     * @param string $canonicalmethod
     * @param null|array $arXPath
     * @param null|array $prefixList
     * @return string
     */
    protected function canonicalizeData($node, $canonicalmethod, $arXPath=null, $prefixList=null)
    {
        $exclusive = false;
        $withComments = false;
        switch ($canonicalmethod) {
            case 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315':
                $exclusive = false;
                $withComments = false;
                break;
            case 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments':
                $withComments = true;
                break;
            case 'http://www.w3.org/2001/10/xml-exc-c14n#':
                $exclusive = true;
                break;
            case 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments':
                $exclusive = true;
                $withComments = true;
                break;
            default:
                throw new Exception('Invalid CanonicalizationMethod: '.$canonicalmethod);
        }

        /*
         * Canonicalize the document element through DOMDocument::C14N() when
         * the output matches DOMElement::C14N().
         *
         * A processing instruction (or comment, WithComments) before the
         * document element is excluded when canonicalizing the element; one
         * after it is excluded too unless the pre-5.0 document form is
         * requested (see $acceptPre5RootElementDigests).
         */
        if (is_null($arXPath)
            && ($node->ownerDocument !== null)
            && ($node->ownerDocument->documentElement !== null)
            && $node->isSameNode($node->ownerDocument->documentElement)) {
            $hasExtraRootSibling = false;
            $element = $node;
            while ($refnode = $element->previousSibling) {
                if ($refnode->nodeType == XML_PI_NODE || (($refnode->nodeType == XML_COMMENT_NODE) && $withComments)) {
                    $hasExtraRootSibling = true;
                    break;
                }
                $element = $refnode;
            }
            if (!$hasExtraRootSibling && !$this->canonicalizeRootElementAsDocument) {
                $element = $node;
                while ($refnode = $element->nextSibling) {
                    if ($refnode->nodeType == XML_PI_NODE || (($refnode->nodeType == XML_COMMENT_NODE) && $withComments)) {
                        $hasExtraRootSibling = true;
                        break;
                    }
                    $element = $refnode;
                }
            }
            if (!$hasExtraRootSibling) {
                $node = $node->ownerDocument;
            }
        }

        try {
            $ret = $node->C14N($exclusive, $withComments, $arXPath, $prefixList);
        } catch (\Error $e) {
            /*
             * PHP raises an Error, not an Exception, when the XPath
             * expression of a transform cannot be evaluated. Report it like
             * any other canonicalization failure.
             */
            throw new Exception("Canonicalization failed", 0, $e);
        }
        if ($ret === false) {
            throw new Exception("Canonicalization failed");
        }
        return $ret; 
    }

    /**
     * Check SignedInfo against $maxSignedInfoNodes and
     * $maxSignedInfoNamespaces before it is canonicalized.
     *
     * The ancestors are visited first, then SignedInfo and its descendants
     * in document order without recursion. Each element is read once: the
     * node count, including that element's ordinary attributes, is checked
     * first, then its namespace declarations are added. The check throws as
     * soon as the running total of either count is over its limit, so it
     * does not visit nodes after that point. The element that takes the
     * total over the limit has the names of all of its attributes and
     * declarations read; see countNamespaceDeclarations().
     *
     * @param DOMElement $signedInfo
     * @throws Exception when SignedInfo is over either limit
     */
    private function assertSignedInfoWithinLimits(DOMElement $signedInfo)
    {
        $nodeLimit = $this->maxSignedInfoNodes;
        $nsLimit = $this->maxSignedInfoNamespaces;
        $nsError = 'Too many namespace declarations for SignedInfo with a max allowed of '.$nsLimit;

        $declarations = 0;
        for ($el = $signedInfo->parentNode; $el instanceof DOMElement; $el = $el->parentNode) {
            $declarations += $this->countNamespaceDeclarations($el, $nsLimit - $declarations);
            if ($declarations > $nsLimit) {
                throw new Exception($nsError);
            }
        }

        $nodes = 0;
        $node = $signedInfo;
        while (true) {
            $nodes++;
            if ($node instanceof DOMElement) {
                /* DOMElement::$attributes lists ordinary attributes only, not xmlns declarations. */
                $nodes += $node->attributes->length;
            }
            if ($nodes > $nodeLimit) {
                throw new Exception('Too many nodes in SignedInfo with a max allowed of '.$nodeLimit);
            }
            if ($node instanceof DOMElement) {
                $declarations += $this->countNamespaceDeclarations($node, $nsLimit - $declarations);
                if ($declarations > $nsLimit) {
                    throw new Exception($nsError);
                }
            }
            if ($node->firstChild !== null) {
                $node = $node->firstChild;
                continue;
            }
            while ($node !== $signedInfo && $node->nextSibling === null) {
                $node = $node->parentNode;
            }
            if ($node === $signedInfo) {
                return;
            }
            $node = $node->nextSibling;
        }
    }

    /**
     * Number of namespace declarations written on the start tag of $el,
     * counting at most $remaining + 1.
     *
     * DOMElement::getAttributeNames() lists the element's own declarations
     * (xmlns and xmlns:prefix) and its ordinary attributes, as names only.
     * Inherited declarations and the predefined xml prefix are not listed,
     * so the result is never negative. PHP builds the complete list of
     * names before the count starts; counting stops once it passes
     * $remaining.
     *
     * @param DOMElement $el
     * @param int $remaining
     * @return int
     */
    private function countNamespaceDeclarations(DOMElement $el, $remaining)
    {
        $count = 0;
        foreach ($el->getAttributeNames() as $name) {
            if ($name === 'xmlns' || strncmp($name, 'xmlns:', 6) === 0) {
                if (++$count > $remaining) {
                    break;
                }
            }
        }
        return $count;
    }

    /**
     * @return null|string
     */
    public function canonicalizeSignedInfo()
    {

        $doc = $this->sigNode->ownerDocument;
        $canonicalmethod = null;
        if ($doc) {
            $xpath = $this->getXPathObj();
            $query = "./secdsig:SignedInfo";
            $nodeset = $xpath->query($query, $this->sigNode, false);
            if ($nodeset->length > 1) {
                throw new Exception("Invalid structure - Too many SignedInfo elements found");
            }
            if ($signInfoNode = $nodeset->item(0)) {
                $this->assertSignedInfoWithinLimits($signInfoNode);
                $query = "./secdsig:CanonicalizationMethod";
                $nodeset = $xpath->query($query, $signInfoNode, false);
                if ($nodeset->length > 1) {
                    throw new Exception("Invalid structure - Too many CanonicalizationMethod elements found");
                }
                $prefixList = null;
                $canonNode = $nodeset->item(0);
                if ($canonNode instanceof DOMElement) {
                    $canonicalmethod = $canonNode->getAttribute('Algorithm');
                    $prefixes = array();
                    foreach ($canonNode->childNodes as $node)
                    {
                        if ($node instanceof DOMElement
                            && $node->localName == 'InclusiveNamespaces'
                            && $node->namespaceURI === self::EXC_C14N) {
                            if ($pfx = $node->getAttribute('PrefixList')) {
                                foreach (array_filter(explode(' ', $pfx)) as $prefix) {
                                    /* A prefix listed more than once is passed to C14N once. */
                                    $prefixes[$prefix] = true;
                                }
                            }
                        }
                    }
                    if (count($prefixes) > 0) {
                        $prefixList = array_map('strval', array_keys($prefixes));
                    }
                }
                $query = "./secdsig:SignatureMethod";
                $nodeset = $xpath->query($query, $signInfoNode, false);
                if ($nodeset->length > 1) {
                    throw new Exception("Invalid structure - Too many SignatureMethod elements found");
                }
                $this->signedInfo = $this->canonicalizeData($signInfoNode, $canonicalmethod, null, $prefixList);
                return $this->signedInfo;
            }
        }
        return null;
    }

    /**
     * @param string $digestAlgorithm
     * @param string $data
     * @param bool $encode
     * @return string
     * @throws Exception
     */
    public function calculateDigest($digestAlgorithm, $data, $encode = true)
    {
        switch ($digestAlgorithm) {
            case self::SHA1:
                $alg = 'sha1';
                break;
            case self::SHA256:
                $alg = 'sha256';
                break;
            case self::SHA384:
                $alg = 'sha384';
                break;
            case self::SHA512:
                $alg = 'sha512';
                break;
            case self::RIPEMD160:
                $alg = 'ripemd160';
                break;
            default:
                throw new Exception("Cannot validate digest: Unsupported Algorithm <$digestAlgorithm>");
        }

        $digest = hash($alg, $data, true);
        if ($encode) {
            $digest = base64_encode($digest);
        }
        return $digest;

    }

    /**
     * @param DOMElement $refNode
     * @param string $data
     * @return bool
     */
    public function validateDigest($refNode, $data)
    {
        $xpath = new DOMXPath($refNode->ownerDocument);
        $xpath->registerNamespace('secdsig', self::XMLDSIGNS);
        $query = './secdsig:DigestMethod';
        $nodeset = $xpath->query($query, $refNode, false);
        if ($nodeset === false || $nodeset->length !== 1) {
            throw new Exception('Invalid structure - Expected exactly one DigestMethod element');
        }
        $digestMethod = $nodeset->item(0);
        if (! $digestMethod instanceof DOMElement) {
            throw new Exception('Invalid structure - Expected exactly one DigestMethod element');
        }
        $digestAlgorithm = $digestMethod->getAttribute('Algorithm');
        if (! in_array($digestAlgorithm, $this->allowedDigestAlgorithms, true)) {
            throw new Exception("DigestMethod algorithm is not allowed: '$digestAlgorithm'");
        }
        $digValue = $this->calculateDigest($digestAlgorithm, $data, false);
        $query = './secdsig:DigestValue';
        $nodeset = $xpath->query($query, $refNode, false);
        if ($nodeset === false || $nodeset->length !== 1) {
            throw new Exception('Invalid structure - Expected exactly one DigestValue element');
        }
        $digestValue = $nodeset->item(0)->textContent;
        $decoded = base64_decode($digestValue, true);
        if ($decoded === false) {
            return false;
        }
        return hash_equals($digValue, $decoded);
    }

    /**
     * @param DOMElement $refNode
     * @param DOMNode $objData
     * @param bool $includeCommentNodes
     * @param bool $signing
     * @return string
     * @throws Exception
     */
    public function processTransforms($refNode, $objData, $includeCommentNodes = true, $signing = false)
    {
        $data = $objData;
        $xpath = new DOMXPath($refNode->ownerDocument);
        $xpath->registerNamespace('secdsig', self::XMLDSIGNS);
        $query = './secdsig:Transforms/secdsig:Transform';
        $nodelist = $xpath->query($query, $refNode, false);
        $canonicalMethod = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
        $arXPath = null;
        $prefixList = null;
        $xpathTransformCount = 0;
        $enveloped = false;
        if ($nodelist !== false) {
            foreach ($nodelist AS $transform) {
                if (! $transform instanceof DOMElement) {
                    continue;
                }
                $algorithm = $transform->getAttribute("Algorithm");
                switch ($algorithm) {
                    case 'http://www.w3.org/2001/10/xml-exc-c14n#':
                    case 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments':

                        if (!$includeCommentNodes) {
                            /* We remove comment nodes by forcing it to use a canonicalization
                             * without comments.
                             */
                            $canonicalMethod = 'http://www.w3.org/2001/10/xml-exc-c14n#';
                        } else {
                            $canonicalMethod = $algorithm;
                        }

                        $node = $transform->firstChild;
                        while ($node) {
                            if ($node instanceof DOMElement
                                && $node->localName == 'InclusiveNamespaces'
                                && $node->namespaceURI === self::EXC_C14N) {
                                if ($pfx = $node->getAttribute('PrefixList')) {
                                    $arpfx = array();
                                    $pfxlist = explode(" ", $pfx);
                                    foreach ($pfxlist AS $pfx) {
                                        $val = trim($pfx);
                                        if (! empty($val)) {
                                            $arpfx[] = $val;
                                        }
                                    }
                                    if (count($arpfx) > 0) {
                                        $prefixList = $arpfx;
                                    }
                                }
                                break;
                            }
                            $node = $node->nextSibling;
                        }
                        break;
                    case 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315':
                    case 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments':
                        if (!$includeCommentNodes) {
                            /* We remove comment nodes by forcing it to use a canonicalization
                             * without comments.
                             */
                            $canonicalMethod = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
                        } else {
                            $canonicalMethod = $algorithm;
                        }

                        break;
                    case self::ENVELOPED:
                        $enveloped = true;
                        break;
                    case 'http://www.w3.org/TR/1999/REC-xpath-19991116':
                        /*
                         * The verify path rejects XPath transforms unless
                         * allowXPathTransforms is set. At most one is applied
                         * per reference; $maxXPathTransforms still applies
                         * when it is lower.
                         */
                        if (! $signing && ! $this->allowXPathTransforms) {
                            throw new Exception(
                                'XPath Transforms are not allowed during verification; set '
                                . 'XMLSecurityDSig::$allowXPathTransforms = true to enable them'
                            );
                        }
                        $xpathTransformCount++;
                        $xpathLimit = $this->effectiveXPathTransformLimit();
                        if ($xpathTransformCount > $xpathLimit) {
                            throw new Exception(
                                'Too many XPath Transformations found ('.$nodelist->length.') with a max allowed of '.$xpathLimit
                            );
                        }
                        $node = $transform->firstChild;
                        while ($node) {
                            if ($node->localName == 'XPath'
                                && ($node->namespaceURI === self::XMLDSIGNS || $node->namespaceURI === null || $node->namespaceURI === '')) {
                                $arXPath = array();
                                $arXPath['query'] = '(.//. | .//@* | .//namespace::*)['.$node->nodeValue.']';
                                $arXPath['namespaces'] = array();
                                $nslist = $xpath->query('./namespace::*', $node);
                                foreach ($nslist AS $nsnode) {
                                    /* Exclude xml and the default xmlns (empty prefix). */
                                    if ($nsnode->localName != "xml" && $nsnode->localName !== '' && $nsnode->localName !== 'xmlns') {
                                        $arXPath['namespaces'][$nsnode->localName] = $nsnode->nodeValue;
                                    }
                                }
                                $nsCount = count($arXPath['namespaces']);
                                if ($nsCount > $this->maxXPathNamespaces) {
                                    throw new Exception(
                                        'Too many namespaces in XPath Transformation found ('.$nsCount.')  with a max allowed of '.$this->maxXPathNamespaces
                                    );
                                }
                                break;
                            }
                            $node = $node->nextSibling;
                        }
                        break;
                    default:
                        throw new Exception("Transform algorithm is not supported: '$algorithm'");
                }
            }
            }
        $sig = null;
        $sigParent = null;
        $sigNextSibling = null;

        /*
         * Temporarily detach an enveloped Signature for canonicalization,
         * then restore it so validation does not mutate the caller's DOM.
         */
        if ($enveloped) {
            $candidate = $this->sigNode;
            $ancestor = $data instanceof DOMDocument ? $data->documentElement : $data;
            if ($candidate instanceof DOMElement
                && $candidate->parentNode !== null
                && $ancestor !== null
                && ! $candidate->isSameNode($ancestor)) {
                $walk = $candidate->parentNode;
                while ($walk !== null) {
                    if ($walk->isSameNode($ancestor)) {
                        $sig = $candidate;
                        $sigParent = $sig->parentNode;
                        $sigNextSibling = $sig->nextSibling;
                        $sigParent->removeChild($sig);
                        break;
                    }
                    $walk = $walk->parentNode;
                }
            }
        }

        try {
            $data = $this->canonicalizeData($objData, $canonicalMethod, $arXPath, $prefixList);
        } finally {
            if ($sig !== null && $sigParent !== null && $sig->parentNode === null) {
                $sigParent->insertBefore($sig, $sigNextSibling);
            }
        }
        return $data;
    }

    /**
     * Parse a Reference @URI as a same-document reference.
     *
     * Only the empty URI and a URI that starts with "#" and has a non-empty
     * remainder are accepted. The remainder is the identifier and is compared
     * exactly to an ID attribute value.
     *
     * @param string $uri
     * @return array{identifier: ?string} identifier is null for the empty URI
     * @throws Exception
     */
    protected function parseSameDocumentURI($uri)
    {
        if ($uri === '') {
            return array('identifier' => null);
        }

        if ($uri[0] !== '#' || substr($uri, 1) === '') {
            throw new Exception('Reference URI must be a same-document reference');
        }

        return array('identifier' => substr($uri, 1));
    }

    /**
     * Resolve the data object for a Reference before digests/transforms run.
     *
     * @param DOMElement $refNode
     * @return array{dataObject: DOMNode, includeCommentNodes: bool, identifier: ?string}
     * @throws Exception
     */
    protected function resolveReferenceData($refNode)
    {
        /*
         * Same-document references must omit comments from the digest.
         * See: http://www.w3.org/TR/xmldsig-core/#sec-ReferenceProcessingModel
         */
        $includeCommentNodes = false;
        $identifier = null;

        if ($refNode->hasAttribute("URI")) {
            $uri = $refNode->getAttribute("URI");
            $parsed = $this->parseSameDocumentURI($uri);
            $identifier = $parsed['identifier'];

            if ($identifier !== null) {
                $xPath = new DOMXPath($refNode->ownerDocument);
                $root = $refNode->ownerDocument->documentElement;
                /*
                 * Register only prefixes that idKeys actually use. A caller
                 * idNS entry wins; otherwise use the document element's
                 * binding. The lookup then ignores other in-scope declarations.
                 */
                $registered = array();
                /* The fragment is compared to the attribute value as is. */
                $idLiteral = XPath::quoteValue($identifier);
                $iDlist = '@Id='.$idLiteral;
                foreach ($this->idKeys as $idKey) {
                    $attrName = XPath::filterAttrName($idKey);
                    if ($attrName === '' || $attrName !== $idKey) {
                        throw new Exception('Invalid idKeys attribute name');
                    }
                    $colon = strpos($attrName, ':');
                    if ($colon !== false) {
                        $prefix = substr($attrName, 0, $colon);
                        if (! isset($registered[$prefix])) {
                            $uri = null;
                            if (is_array($this->idNS)
                                && isset($this->idNS[$prefix])
                                && is_string($this->idNS[$prefix])
                                && $this->idNS[$prefix] !== '') {
                                $uri = $this->idNS[$prefix];
                            } elseif ($root instanceof DOMElement) {
                                $lookedUp = $root->lookupNamespaceURI($prefix);
                                if (is_string($lookedUp) && $lookedUp !== '') {
                                    $uri = $lookedUp;
                                }
                            }
                            if ($uri !== null) {
                                $xPath->registerNamespace($prefix, $uri);
                            }
                            $registered[$prefix] = true;
                        }
                    }
                    $iDlist .= ' or @'.$attrName.'='.$idLiteral;
                }
                $query = '//*['.$iDlist.']';
                $nodeset = $xPath->query($query, null, false);
                if ($nodeset === false || $nodeset->length === 0) {
                    throw new Exception('Reference URI does not identify a node');
                }
                if ($nodeset->length > 1) {
                    throw new Exception('Reference URI identifies multiple nodes');
                }
                $dataObject = $nodeset->item(0);
            } else {
                $dataObject = $refNode->ownerDocument;
            }
        } else {
            /* No URI attribute — whole document, comments omitted. */
            $dataObject = $refNode->ownerDocument;
        }

        if (! $dataObject instanceof DOMNode) {
            throw new Exception('Reference URI could not be resolved');
        }

        return array(
            'dataObject' => $dataObject,
            'includeCommentNodes' => $includeCommentNodes,
            'identifier' => $identifier,
        );
    }

    /**
     * @param DOMElement $refNode
     * @return bool
     * @throws Exception
     */
    public function processRefNode($refNode)
    {
        $resolved = $this->resolveReferenceData($refNode);
        $data = $this->processTransforms(
            $refNode,
            $resolved['dataObject'],
            $resolved['includeCommentNodes']
        );
        if (!$this->validateDigest($refNode, $data)
            && !$this->validatePre5RootElementDigest($refNode, $resolved)) {
            return false;
        }

        /*
         * Record the reference target. It may hold content outside the
         * transformed data that was digested.
         */
        if (! empty($resolved['identifier'])) {
            $this->validatedNodes[$resolved['identifier']] = $resolved['dataObject'];
        } else {
            $this->validatedNodes[] = $resolved['dataObject'];
        }

        return true;
    }

    /**
     * Check a reference to the document element once more in the form
     * versions before 5.0 digested it (see $acceptPre5RootElementDigests).
     * Returns false unless that option is on, the reference resolved to the
     * document element by ID, and a processing instruction follows the
     * document element; otherwise both forms give the same data.
     *
     * @param DOMElement $refNode
     * @param array{dataObject: DOMNode, includeCommentNodes: bool, identifier: ?string} $resolved
     * @return bool
     * @throws Exception
     */
    private function validatePre5RootElementDigest($refNode, array $resolved)
    {
        $node = $resolved['dataObject'];
        if (! $this->acceptPre5RootElementDigests
            || $resolved['identifier'] === null
            || ! $node instanceof DOMElement
            || $node->ownerDocument === null
            || $node->ownerDocument->documentElement === null
            || ! $node->isSameNode($node->ownerDocument->documentElement)) {
            return false;
        }
        $followed = false;
        for ($sibling = $node->nextSibling; $sibling !== null; $sibling = $sibling->nextSibling) {
            if ($sibling->nodeType === XML_PI_NODE) {
                $followed = true;
                break;
            }
        }
        if (! $followed) {
            return false;
        }
        $this->canonicalizeRootElementAsDocument = true;
        try {
            $data = $this->processTransforms($refNode, $node, $resolved['includeCommentNodes']);
        } finally {
            $this->canonicalizeRootElementAsDocument = false;
        }
        return $this->validateDigest($refNode, $data);
    }

    /**
     * @param DOMElement $refNode
     * @return string|null
     */
    public function getRefNodeID($refNode)
    {
        if ($refNode->hasAttribute("URI")) {
            $uri = $refNode->getAttribute("URI");
            try {
                $parsed = $this->parseSameDocumentURI($uri);
            } catch (Exception $e) {
                return null;
            }
            return $parsed['identifier'];
        }
        return null;
    }

    /**
     * @return array
     * @throws Exception
     */
    public function getRefIDs()
    {
        $refids = array();

        $xpath = $this->getXPathObj();
        $query = "./secdsig:SignedInfo[1]/secdsig:Reference";
        $nodeset = $xpath->query($query, $this->sigNode, false);
        if ($nodeset->length == 0) {
            throw new Exception("Reference nodes not found");
        }
        foreach ($nodeset AS $refNode) {
            if (! $refNode instanceof DOMElement) {
                throw new Exception("Reference nodes not found");
            }
            $refids[] = $this->getRefNodeID($refNode);
        }
        return $refids;
    }

    /**
     * Validate every Reference digest.
     *
     * On success, getValidatedNodes() returns each reference target. That
     * node may hold content outside the transformed data that was digested.
     * Callers using XPath filtering must apply their own understanding of
     * the transforms.
     *
     * On failure, getValidatedNodes() returns null. That includes a failure
     * of a later reference after an earlier reference in the same call
     * succeeded, and a failure that is not an Exception.
     *
     * @return bool
     * @throws Exception
     */
    public function validateReference()
    {
        $this->validatedNodes = null;

        $xpath = $this->getXPathObj();
        $query = "./secdsig:SignedInfo[1]/secdsig:Reference";
        $nodeset = $xpath->query($query, $this->sigNode, false);
        if ($nodeset->length == 0) {
            throw new Exception("Reference nodes not found");
        }

        /* Initialize/reset the list of validated nodes. */
        $this->validatedNodes = array();

        /*
         * Do not detach the Signature here. PHP's C14N returns an empty string
         * for nodes that live under a detached subtree (e.g. ds:Object), which
         * would break same-document refs into the Signature. The
         * enveloped-signature Transform removes sigNode only when it is a
         * proper descendant of the node being digested.
         */
        try {
            foreach ($nodeset AS $refNode) {
                if (! $refNode instanceof DOMElement) {
                    throw new Exception("Reference validation failed");
                }
                if (! $this->processRefNode($refNode)) {
                    throw new Exception("Reference validation failed");
                }
            }
        } catch (\Throwable $e) {
            $this->validatedNodes = null;
            throw $e;
        }
        return true;
    }

    /**
     * @param DOMNode $sinfoNode
     * @param DOMDocument|DOMElement $node
     * @param string $algorithm
     * @param null|array $arTransforms
     * @param null|array $options
     */
    protected function addRefInternal($sinfoNode, $node, $algorithm, $arTransforms=null, $options=null)
    {
        $this->assertAtMostOneXPathTransform($arTransforms);

        $prefix = null;
        $prefix_ns = null;
        $id_name = 'Id';
        $overwrite_id  = true;
        $force_uri = false;
        $omit_uri = false;
        $transforms_elem = true;

        if (is_array($options)) {
            $prefix = empty($options['prefix']) ? null : $options['prefix'];
            $prefix_ns = empty($options['prefix_ns']) ? null : $options['prefix_ns'];
            $id_name = empty($options['id_name']) ? 'Id' : $options['id_name'];
            $overwrite_id = !isset($options['overwrite']) ? true : (bool) $options['overwrite'];
            $force_uri = !isset($options['force_uri']) ? false : (bool) $options['force_uri'];
            $omit_uri = !isset($options['omit_uri']) ? false : (bool) $options['omit_uri'];
            $transforms_elem = !isset($options['transforms_elem']) ? true : (bool) $options['transforms_elem'];
        }

        $attname = $id_name;
        if (! empty($prefix)) {
            $attname = $prefix.':'.$attname;
        }

        /*
         * A Reference without a URI is resolved by the verifier as the whole
         * document. Only a DOMDocument, or the document element standing for
         * it, can therefore be referenced without a URI. A nested element
         * needs a URI so the verifier can find it again; reject it before
         * anything is added to SignedInfo.
         */
        if ($omit_uri && ! $node instanceof DOMDocument) {
            $ownerDoc = $node->ownerDocument;
            if ($ownerDoc === null
                || $ownerDoc->documentElement === null
                || ! $node->isSameNode($ownerDoc->documentElement)) {
                throw new Exception(
                    'omit_uri is only supported for a DOMDocument or its document element; '
                    . 'a nested element must be referenced by URI'
                );
            }
            /* The omitted URI identifies the document, so digest the document. */
            $node = $ownerDoc;
        }

        $refNode = $this->createNewSignNode('Reference');
        $sinfoNode->appendChild($refNode);

        /*
         * The Reference is now in SignedInfo. Any failure below removes it
         * and rethrows the original exception. An ID written for this
         * Reference is removed again, and an ID that was overwritten is
         * put back. An ID that was only read is left as it was.
         */
        $idSnapshot = null;
        $nsSnapshot = null;
        $idWritten = false;
        try {
            if (! $omit_uri) {
                if (! $node instanceof DOMDocument) {
                    $uri = null;
                    if (! $overwrite_id) {
                        $uri = $prefix_ns ? $node->getAttributeNS($prefix_ns, $id_name) : $node->getAttribute($id_name);
                    }
                    if (empty($uri)) {
                        $uri = self::generateGUID();
                        $idSnapshot = $this->captureIdAttribute($node, $prefix_ns, $id_name, $attname);
                        $nsSnapshot = $this->captureNamespaceSnapshot($node);
                        $node->setAttributeNS($prefix_ns, $attname, $uri);
                        $idWritten = true;
                    }
                    $refNode->setAttribute("URI", '#'.$uri);
                } elseif ($force_uri) {
                    $refNode->setAttribute("URI", '');
                }
            }

            if ($transforms_elem) {
                $transNodes = $this->createNewSignNode('Transforms');
                $refNode->appendChild($transNodes);

                if (is_array($arTransforms)) {
                    foreach ($arTransforms AS $transform) {
                        $transNode = $this->createNewSignNode('Transform');
                        $transNodes->appendChild($transNode);
                        if (is_array($transform) &&
                            (! empty($transform['http://www.w3.org/TR/1999/REC-xpath-19991116'])) &&
                            (! empty($transform['http://www.w3.org/TR/1999/REC-xpath-19991116']['query']))) {
                            $transNode->setAttribute('Algorithm', 'http://www.w3.org/TR/1999/REC-xpath-19991116');
                            $XPathNode = $this->createNewSignNode('XPath', $transform['http://www.w3.org/TR/1999/REC-xpath-19991116']['query']);
                            $transNode->appendChild($XPathNode);
                            if (! empty($transform['http://www.w3.org/TR/1999/REC-xpath-19991116']['namespaces'])) {
                                foreach ($transform['http://www.w3.org/TR/1999/REC-xpath-19991116']['namespaces'] AS $prefix => $namespace) {
                                    $XPathNode->setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:$prefix", $namespace);
                                }
                            }
                        } else {
                            $transNode->setAttribute('Algorithm', $transform);
                        }
                    }
                } elseif (! empty($this->canonicalMethod)) {
                    $transNode = $this->createNewSignNode('Transform');
                    $transNodes->appendChild($transNode);
                    $transNode->setAttribute('Algorithm', $this->canonicalMethod);
                }
            }

            /*
             * Every Reference written here has no URI, URI="" or URI="#id". The
             * verifier dereferences all three without comments, so a
             * WithComments canonicalization transform sees no comments on either
             * side. Digest the same node set the verifier will.
             */
            $canonicalData = $this->processTransforms($refNode, $node, false, true);
            $digValue = $this->calculateDigest($algorithm, $canonicalData);
        } catch (\Throwable $e) {
            if ($refNode->parentNode !== null) {
                $refNode->parentNode->removeChild($refNode);
            }
            if ($idWritten && $node instanceof DOMElement) {
                $this->revertWrittenIdAttribute($node, $prefix_ns, $id_name, $attname, $idSnapshot, $nsSnapshot);
            }
            throw $e;
        }

        $digestMethod = $this->createNewSignNode('DigestMethod');
        $refNode->appendChild($digestMethod);
        $digestMethod->setAttribute('Algorithm', $algorithm);

        $digestValue = $this->createNewSignNode('DigestValue', $digValue);
        $refNode->appendChild($digestValue);
    }

    /**
     * Locate the ID attribute this call would write.
     *
     * A prefix_ns looks the attribute up by namespace. Otherwise the lookup
     * is by the attribute name.
     *
     * @param DOMElement $node
     * @param string|null $prefixNs
     * @param string $idName
     * @param string $attName
     * @return DOMAttr|null
     */
    private function findIdAttribute(DOMElement $node, $prefixNs, $idName, $attName)
    {
        if (is_string($prefixNs) && $prefixNs !== '') {
            $attr = $node->getAttributeNodeNS($prefixNs, $idName);
        } else {
            $attr = $node->getAttributeNode($attName);
        }
        return ($attr instanceof DOMAttr) ? $attr : null;
    }

    /**
     * Record an existing ID attribute before it is overwritten.
     *
     * @param DOMElement $node
     * @param string|null $prefixNs
     * @param string $idName
     * @param string $attName
     * @return array{name: string, localName: string, namespaceURI: ?string, prefix: ?string, value: string, isId: bool}|null
     */
    private function captureIdAttribute(DOMElement $node, $prefixNs, $idName, $attName)
    {
        $attr = $this->findIdAttribute($node, $prefixNs, $idName, $attName);
        if (! $attr instanceof DOMAttr) {
            return null;
        }
        return array(
            'name' => $attr->nodeName,
            'localName' => (string) $attr->localName,
            'namespaceURI' => $attr->namespaceURI,
            'prefix' => $attr->prefix,
            'value' => $attr->value,
            'isId' => $attr->isId(),
        );
    }

    /**
     * In-scope prefix to namespace URI map, omitting the xml prefix.
     *
     * @param DOMElement $node
     * @return array<string, string>
     */
    private function inScopeNamespaceMap(DOMElement $node)
    {
        $map = array();
        $owner = $node->ownerDocument;
        if (! $owner instanceof DOMDocument) {
            return $map;
        }
        $xpath = new DOMXPath($owner);
        $nodes = $xpath->query('namespace::*', $node);
        if ($nodes === false) {
            return $map;
        }
        foreach ($nodes as $ns) {
            /*
             * namespace::* yields DOMNameSpaceNode, which is not a DOMNode
             * on this PHP. Read the prefix and URI from the node directly.
             */
            if (! is_object($ns) || ! isset($ns->localName) || $ns->localName === 'xml') {
                continue;
            }
            $map[$ns->localName] = $ns->nodeValue;
        }
        return $map;
    }

    /**
     * Namespace bindings on the target before an ID is written.
     *
     * inScope is every prefix visible on the target. local is the subset
     * declared on the target rather than inherited: a prefix is local when
     * the parent does not bind it, or binds it to a different URI.
     *
     * @param DOMElement $node
     * @return array{inScope: array<string, string>, local: array<string, string>}
     */
    private function captureNamespaceSnapshot(DOMElement $node)
    {
        $inScope = $this->inScopeNamespaceMap($node);
        $inherited = array();
        $parent = $node->parentNode;
        if ($parent instanceof DOMElement) {
            $inherited = $this->inScopeNamespaceMap($parent);
        }
        $local = array();
        foreach ($inScope as $prefix => $uri) {
            if (! array_key_exists($prefix, $inherited) || $inherited[$prefix] !== $uri) {
                $local[$prefix] = $uri;
            }
        }
        return array(
            'inScope' => $inScope,
            'local' => $local,
        );
    }

    /**
     * Drop local namespace declarations this call added.
     *
     * A declaration that was already on the target is kept. An inherited
     * binding is kept. A new prefix, or a local redeclaration of a prefix
     * to a different URI, is removed.
     *
     * @param DOMElement $node
     * @param array<string, string> $originalLocal
     */
    private function removeAddedNamespaceDeclarations(DOMElement $node, array $originalLocal)
    {
        for ($i = 0; $i < 8; $i++) {
            $removed = false;
            $parent = $node->parentNode;
            $inherited = ($parent instanceof DOMElement) ? $this->inScopeNamespaceMap($parent) : array();
            foreach ($this->inScopeNamespaceMap($node) as $prefix => $uri) {
                if ($prefix === '' || $prefix === 'xml') {
                    continue;
                }
                $isLocal = ! array_key_exists($prefix, $inherited) || $inherited[$prefix] !== $uri;
                if (! $isLocal) {
                    continue;
                }
                if (array_key_exists($prefix, $originalLocal) && $originalLocal[$prefix] === $uri) {
                    continue;
                }
                $node->removeAttributeNS($uri, $prefix);
                $removed = true;
                break;
            }
            if (! $removed) {
                return;
            }
        }
    }

    /**
     * Undo an ID attribute written for a Reference that was not finished.
     *
     * An attribute that was not present is removed. An attribute that was
     * overwritten is restored with its text, qualified name, namespace,
     * prefix and ID status, so getElementById() finds the element again
     * when the attribute had been registered with setIdAttribute(),
     * setIdAttributeNS() or setIdAttributeNode(), and does not find it when
     * an xml:id had been unregistered. Namespace declarations added for that ID are removed. A
     * binding that was already on the element or an ancestor is left in
     * place.
     *
     * @param DOMElement $node
     * @param string|null $prefixNs
     * @param string $idName
     * @param string $attName
     * @param array{name: string, localName: string, namespaceURI: ?string, prefix: ?string, value: string, isId: bool}|null $snapshot
     * @param array{inScope: array<string, string>, local: array<string, string>}|null $nsSnapshot
     */
    private function revertWrittenIdAttribute(DOMElement $node, $prefixNs, $idName, $attName, $snapshot, $nsSnapshot)
    {
        $current = $this->findIdAttribute($node, $prefixNs, $idName, $attName);
        if ($current instanceof DOMAttr) {
            $node->removeAttributeNode($current);
        }
        if ($snapshot !== null) {
            $ns = $snapshot['namespaceURI'];
            if (is_string($ns) && $ns !== '') {
                $node->setAttributeNS($ns, $snapshot['name'], $snapshot['value']);
                $restored = $node->getAttributeNodeNS($ns, $snapshot['localName']);
            } else {
                $node->setAttribute($snapshot['name'], $snapshot['value']);
                $restored = $node->getAttributeNode($snapshot['name']);
            }
            /*
             * The attribute is recreated, and a new attribute is an ID only
             * when the DTD or xml:id makes it one. Give it the ID status the
             * original had, in either direction: register it again if it was
             * registered, and unregister an xml:id the caller had unregistered.
             */
            if ($restored instanceof DOMAttr && $restored->isId() !== $snapshot['isId']) {
                $node->setIdAttributeNode($restored, $snapshot['isId']);
            }
        }
        if (is_array($nsSnapshot)) {
            $this->removeAddedNamespaceDeclarations($node, $nsSnapshot['local']);
        }
    }

    /**
     * @param DOMDocument|DOMElement $node
     * @param string $algorithm
     * @param null|array $arTransforms
     * @param null|array $options
     */
    public function addReference($node, $algorithm, $arTransforms=null, $options=null)
    {
        $xpath = $this->getXPathObj();
        if (! $xpath) {
            throw new Exception('Cannot locate signature context for addReference');
        }
        $query = "./secdsig:SignedInfo";
        $nodeset = $xpath->query($query, $this->sigNode, false);
        $sInfo = $nodeset->item(0);
        if (! $sInfo) {
            throw new Exception('Cannot locate SignedInfo for addReference');
        }
        $this->addRefInternal($sInfo, $node, $algorithm, $arTransforms, $options);
    }

    /**
     * @param array $arNodes
     * @param string $algorithm
     * @param null|array $arTransforms
     * @param null|array $options
     */
    public function addReferenceList($arNodes, $algorithm, $arTransforms=null, $options=null)
    {
        $xpath = $this->getXPathObj();
        if (! $xpath) {
            throw new Exception('Cannot locate signature context for addReferenceList');
        }
        $query = "./secdsig:SignedInfo";
        $nodeset = $xpath->query($query, $this->sigNode, false);
        $sInfo = $nodeset->item(0);
        if (! $sInfo) {
            throw new Exception('Cannot locate SignedInfo for addReferenceList');
        }
        foreach ($arNodes AS $node) {
            $this->addRefInternal($sInfo, $node, $algorithm, $arTransforms, $options);
        }
    }

    /**
     * @param DOMElement|string $data
     * @param null|string $mimetype
     * @param null|string $encoding
     * @return DOMElement
     */
    public function addObject($data, $mimetype=null, $encoding=null)
    {
        $objNode = $this->createNewSignNode('Object');
        $this->sigNode->appendChild($objNode);
        if (! empty($mimetype)) {
            $objNode->setAttribute('MimeType', $mimetype);
        }
        if (! empty($encoding)) {
            $objNode->setAttribute('Encoding', $encoding);
        }

        if ($data instanceof DOMElement) {
            $newData = $this->sigNode->ownerDocument->importNode($data, true);
        } else {
            $newData = $this->sigNode->ownerDocument->createTextNode($data);
        }
        $objNode->appendChild($newData);

        return $objNode;
    }

    /**
     * @param null|DOMNode $node
     * @return null|XMLSecurityKey
     */
    public function locateKey($node=null)
    {
        if (empty($node)) {
            $node = $this->sigNode;
        }
        if (! $node instanceof DOMNode) {
            return null;
        }
        if ($doc = $node->ownerDocument) {
            $xpath = new DOMXPath($doc);
            $xpath->registerNamespace('secdsig', self::XMLDSIGNS);
            $query = "string(./secdsig:SignedInfo/secdsig:SignatureMethod/@Algorithm)";
            $algorithm = $xpath->evaluate($query, $node, false);
            if ($algorithm) {
                if (SLHDSAAlgorithms::recognizes($algorithm)) {
                    return null;
                }
                try {
                    $objKey = new XMLSecurityKey($algorithm, array('type' => 'public'));
                } catch (Exception $e) {
                    return null;
                }
                return $objKey;
            }
        }
        return null;
    }

    /**
     * Returns an int for all signature algorithms (including HMAC-SHA1).
     * There are three outcomes:
     *    1 the signature is verified,
     *    0 the signature does not match,
     *    an Exception is thrown when verification could not be completed,
     *      for example a SignatureValue that is not valid Base64, a key of the
     *      wrong type or one that cannot be loaded, or a SignedInfo structure
     *      that cannot be processed.
     * The return value is only ever 1 or 0. A key whose verifySignature()
     * returns anything else causes an Exception.
     *
     * A key that is not a signature key throws.
     *
     * This does not replace the nodes from validateReference().
     * getValidatedNodes() returns each reference target, which may hold
     * content outside the transformed data that was digested. Callers using
     * XPath filtering must apply their own understanding of the transforms.
     *
     * A return of 0, and any throwable thrown here, leaves
     * getValidatedNodes() null. A return of 1 leaves nodes already recorded
     * by validateReference() in place.
     *
     * "$obj->verify(...) === 1" works for valid and mismatched signatures.
     * Callers that need every failure to be an ordinary rejection should
     * catch the exception at their verification boundary.
     *
     * @param XMLSecurityKey $objKey
     * @return int 1 or 0
     * @throws Exception when verification could not be completed
     */
    public function verify(#[\SensitiveParameter] $objKey)
    {
        try {
            if (! $this->sigNode instanceof DOMElement) {
                throw new Exception('Cannot locate Signature Node');
            }
            $doc = $this->sigNode->ownerDocument;
            $xpath = new DOMXPath($doc);
            $xpath->registerNamespace('secdsig', self::XMLDSIGNS);

            $query = "./secdsig:SignedInfo/secdsig:SignatureMethod";
            $nodeset = $xpath->query($query, $this->sigNode, false);
            if ($nodeset === false || $nodeset->length !== 1) {
                throw new Exception('Invalid structure - Expected exactly one SignatureMethod element');
            }
            $sigMethodNode = $nodeset->item(0);
            if (! $sigMethodNode instanceof DOMElement) {
                throw new Exception('Invalid structure - Expected exactly one SignatureMethod element');
            }
            $sigMethod = $sigMethodNode->getAttribute('Algorithm');

            /*
             * Always bind the document's declared SignatureMethod to the algorithm
             * of the caller-supplied key. The key's algorithm is fixed by the
             * caller -- or, in the locateKey() flow, derived from the same document
             * -- so a mismatch is rejected.
             */
            if ($objKey->type !== $sigMethod) {
                throw new Exception('SignatureMethod algorithm does not match the supplied key type');
            }

            $objKey->assertSignatureKey();

            if (! in_array($sigMethod, $this->allowedSignatureAlgorithms, true)) {
                throw new Exception("SignatureMethod algorithm is not allowed: '$sigMethod'");
            }

            if (SLHDSAAlgorithms::recognizes($sigMethod)) {
                throw new Exception('SLH-DSA XML signatures are not yet supported');
            }

            $query = "./secdsig:SignatureValue";
            $nodeset = $xpath->query($query, $this->sigNode, false);
            if ($nodeset === false || $nodeset->length !== 1) {
                throw new Exception('Invalid structure - Expected exactly one SignatureValue element');
            }
            $sigValue = $nodeset->item(0)->textContent;
            if ($sigValue === '') {
                throw new Exception("Unable to locate SignatureValue");
            }
            $decoded = base64_decode($sigValue, true);
            if ($decoded === false) {
                throw new Exception('SignatureValue is not valid Base64');
            }
            /* SignedInfo is canonicalized for the current selection when it is not cached. */
            if ($this->signedInfo === null && $this->canonicalizeSignedInfo() === null) {
                throw new Exception('Cannot canonicalize SignedInfo');
            }
            $result = $objKey->verifySignature($this->signedInfo, $decoded);
            if ($result !== 0 && $result !== 1) {
                throw new Exception('Key returned an unexpected verification result');
            }
        } catch (\Throwable $e) {
            $this->validatedNodes = null;
            throw $e;
        }
        if ($result !== 1) {
            $this->validatedNodes = null;
        }
        return $result;
    }

    /**
     * Highest number of XPath transforms applied to one reference.
     *
     * $maxXPathTransforms is honored when it is below 1. Any higher value
     * is treated as 1.
     *
     * @return int
     */
    private function effectiveXPathTransformLimit()
    {
        if ($this->maxXPathTransforms > 1) {
            return 1;
        }
        return $this->maxXPathTransforms;
    }

    /**
     * @param mixed $transform
     * @return bool
     */
    private function isXPathTransformSpec($transform)
    {
        if ($transform === 'http://www.w3.org/TR/1999/REC-xpath-19991116') {
            return true;
        }
        return is_array($transform)
            && ! empty($transform['http://www.w3.org/TR/1999/REC-xpath-19991116'])
            && ! empty($transform['http://www.w3.org/TR/1999/REC-xpath-19991116']['query']);
    }

    /**
     * Reject more than one XPath transform before the document is changed.
     *
     * @param null|array $arTransforms
     * @throws Exception
     */
    private function assertAtMostOneXPathTransform($arTransforms)
    {
        if (! is_array($arTransforms)) {
            return;
        }
        $xpathCount = 0;
        foreach ($arTransforms as $transform) {
            if ($this->isXPathTransformSpec($transform)) {
                $xpathCount++;
            }
        }
        $xpathLimit = $this->effectiveXPathTransformLimit();
        if ($xpathCount > $xpathLimit) {
            throw new Exception(
                'Too many XPath Transformations found ('.count($arTransforms).') with a max allowed of '.$xpathLimit
            );
        }
    }

    /**
     * verifyDocument() accepts only canonicalization and enveloped-signature
     * transforms. Any other transform, including XPath, is rejected before
     * it is applied. This includes legacy mode.
     *
     * @throws Exception
     */
    private function assertWholeNodeTransforms()
    {
        $xpath = $this->getXPathObj();
        if (! $xpath || ! $this->sigNode instanceof DOMElement) {
            throw new Exception('Cannot locate Signature Node');
        }
        $allowed = array(
            self::C14N,
            self::C14N_COMMENTS,
            self::EXC_C14N,
            self::EXC_C14N_COMMENTS,
            self::ENVELOPED,
        );
        $query = './secdsig:SignedInfo/secdsig:Reference/secdsig:Transforms/secdsig:Transform';
        $nodeset = $xpath->query($query, $this->sigNode, false);
        if ($nodeset === false) {
            throw new Exception('verifyDocument() only accepts canonicalization and enveloped-signature transforms');
        }
        foreach ($nodeset as $transform) {
            if (! $transform instanceof DOMElement) {
                continue;
            }
            $algorithm = $transform->getAttribute('Algorithm');
            if (! in_array($algorithm, $allowed, true)) {
                throw new Exception(
                    "verifyDocument() only accepts canonicalization and enveloped-signature transforms: '$algorithm'"
                );
            }
        }
    }

    /**
     * Safe, high-level XML signature verification.
     *
     * This is the recommended entry point for relying parties (SAML,
     * WS-Security, etc.). Unlike the low-level primitives, it is safe by
     * default:
     *
     *  - The verification key MUST be supplied by the caller (a pinned key or
     *    trust anchor). The key is NEVER derived from the document's KeyInfo,
     *    so an attacker cannot both supply the message and the key that
     *    verifies it.
     *  - Both the SignatureMethod and every Reference DigestMethod are checked
     *    against $allowedSignatureAlgorithms / $allowedDigestAlgorithms,
     *    the same lists verify() and validateDigest() apply. Both are always
     *    arrays; an empty array allows nothing. The properties are not
     *    modified.
     *  - SignedInfo is canonicalized, then the SignatureValue is checked with
     *    the supplied key. An invalid signature fails before any reference
     *    is looked up, canonicalized, or digested.
     *  - Success is only reported when the SignedInfo signature is valid AND
     *    every Reference digest validated. The set of validated nodes is
     *    returned so callers never have to re-query the document (which would
     *    reintroduce XML Signature Wrapping).
     *  - Each returned node is the reference target. For an enveloped
     *    signature, that node still contains the Signature element and its
     *    descendants (KeyInfo, Object, and so on). Check the expected
     *    element's name, namespace, and protocol-defined position, and
     *    read only the selected application children. Reading the target's
     *    textContent or searching its descendants also walks the Signature
     *    subtree.
     *  - Every Reference Transform must be a canonicalization algorithm this
     *    library supports (c14n, c14n with comments, exclusive c14n, or
     *    exclusive c14n with comments) or the enveloped-signature transform.
     *    Any other transform, including XPath, is rejected after the
     *    signature check and before the transform is applied. This includes
     *    legacy mode. There is no option to allow other transforms on this
     *    path.
     *  - A failed call leaves getValidatedNodes() null, including when this
     *    object previously verified a different document and when the
     *    failure is not an Exception.
     *
     * @param XMLSecurityKey|null  $objKey Trusted/pinned verification key.
     * @param DOMDocument|DOMNode  $objDoc Document (or node) to verify.
     * @param int                  $pos    Which Signature element to verify (default: first).
     * @return array Associative array of validated nodes (id => node). Never empty on success.
     * @throws Exception on any verification failure, including a signature
     *         mismatch (verify() returned 0) and a processing error
     *         (verify() threw).
     */
    public function verifyDocument(#[\SensitiveParameter] $objKey, $objDoc, $pos = 0)
    {
        $this->resetVerificationState();

        if (! $objKey instanceof XMLSecurityKey) {
            throw new Exception('A trusted key must be supplied to verifyDocument()');
        }

        try {
            if (! $this->locateSignature($objDoc, $pos)) {
                throw new Exception('Cannot locate Signature Node');
            }
            if ($this->verify($objKey) !== 1) {
                throw new Exception('Signature validation failed');
            }

            /*
             * Reference lookup, canonicalization, and digests run only after
             * the signature has been checked.
             */
            $this->assertWholeNodeTransforms();
            $this->validateReference();

            $validatedNodes = $this->getValidatedNodes();
            if (empty($validatedNodes)) {
                throw new Exception('Signature verified but no signed nodes were validated');
            }
            return $validatedNodes;
        } catch (\Throwable $e) {
            $this->validatedNodes = null;
            throw $e;
        }
    }

    /**
     * Drop the selected Signature, validated nodes and canonical data
     * recorded by a previous verification or selection.
     */
    private function resetVerificationState()
    {
        $this->validatedNodes = null;
        $this->signedInfo = null;
        $this->sigNode = null;
        $this->resetXPathObj();
    }

    /**
     * @param XMLSecurityKey $objKey
     * @param string $data
     * @return mixed|string
     */
    public function signData(#[\SensitiveParameter] $objKey, $data)
    {
        return $objKey->signData($data);
    }

    /**
     * Sign SignedInfo and add the SignatureValue.
     *
     * When $appendToNode is given, the Signature is appended to it first so
     * that canonicalization sees the final namespace context. If signing
     * then fails, the appended Signature is removed, the signer is left as
     * it was before the call and the original exception is rethrown, so a
     * retry with the same or a new signer adds exactly one Signature.
     *
     * @param XMLSecurityKey $objKey
     * @param null|DOMNode $appendToNode
     */
    public function sign(#[\SensitiveParameter] $objKey, $appendToNode = null)
    {
        // Check before appending a Signature or emitting its SignatureMethod.
        $objKey->assertSignatureKey();
        if (SLHDSAAlgorithms::recognizes($objKey->getAlgorithm())) {
            throw new Exception('SLH-DSA XML signatures are not yet supported');
        }
        if ($this->canonicalMethod === null) {
            throw new Exception('Canonicalization method has not been set');
        }
        // Check the template before it is placed in the caller's document.
        $this->resetXPathObj();
        $this->locateSignInfoForSign();

        $priorSigNode = $this->sigNode;
        $priorParent = null;
        $priorNextSibling = null;
        $priorChildren = null;
        $sMethod = null;
        $priorAlgorithm = null;
        $inserted = null;
        if ($appendToNode != null) {
            /*
             * Remember the parent's children so that only a Signature added
             * by this call is removed again, and remember where the template
             * was: insertSignature() moves the template rather than copying
             * it when it already belongs to the target document.
             */
            $priorChildren = new \SplObjectStorage();
            foreach ($appendToNode->childNodes as $child) {
                $priorChildren[$child] = true;
            }
            if ($priorSigNode !== null) {
                $priorParent = $priorSigNode->parentNode;
                $priorNextSibling = $priorSigNode->nextSibling;
            }
        }
        try {
            // If we have a parent node append it now so C14N properly works
            if ($appendToNode != null) {
                $this->resetXPathObj();
                $returned = $this->appendSignature($appendToNode);
                $inserted = $this->findAppendedSignature($appendToNode, $priorChildren, $returned);
                $target = $inserted;
                if ($target === null && $priorSigNode !== null && $appendToNode->lastChild === $priorSigNode) {
                    // The template was already a child of the parent.
                    $target = $priorSigNode;
                }
                if (! $target instanceof DOMElement) {
                    throw new Exception('Cannot locate signature node after append');
                }
                $this->sigNode = $target;
            }
            list($sInfo, $sMethod) = $this->locateSignInfoForSign();
            $priorAlgorithm = $sMethod->hasAttribute('Algorithm') ? $sMethod->getAttribute('Algorithm') : null;
            $sMethod->setAttribute('Algorithm', $objKey->type);
            $this->assertSignedInfoWithinLimits($sInfo);
            $data = $this->canonicalizeData($sInfo, $this->canonicalMethod);
            $sigValue = base64_encode($this->signData($objKey, $data));
            $sigValueNode = $this->createNewSignNode('SignatureValue', $sigValue);
            if ($infoSibling = $sInfo->nextSibling) {
                $added = $infoSibling->parentNode->insertBefore($sigValueNode, $infoSibling);
            } else {
                $added = $this->sigNode->appendChild($sigValueNode);
            }
            // With strictErrorChecking off, DOM methods return false instead of throwing.
            if (! $added instanceof DOMNode) {
                throw new Exception('Cannot add SignatureValue to the Signature');
            }
        } catch (\Throwable $e) {
            if ($sMethod !== null) {
                if ($priorAlgorithm === null) {
                    $sMethod->removeAttribute('Algorithm');
                } else {
                    $sMethod->setAttribute('Algorithm', $priorAlgorithm);
                }
            }
            if ($appendToNode != null && $inserted === null) {
                // appendSignature() may have attached the Signature and then thrown.
                $inserted = $this->findAppendedSignature($appendToNode, $priorChildren, null);
            }
            if ($inserted !== null && $inserted->parentNode !== null) {
                $inserted->parentNode->removeChild($inserted);
            }
            if ($priorParent !== null && $priorSigNode !== null
                && ($priorSigNode->parentNode !== $priorParent || $priorSigNode->nextSibling !== $priorNextSibling)) {
                if ($priorNextSibling !== null && $priorNextSibling->parentNode === $priorParent) {
                    $priorParent->insertBefore($priorSigNode, $priorNextSibling);
                } else {
                    $priorParent->appendChild($priorSigNode);
                }
            }
            $this->sigNode = $priorSigNode;
            $this->resetXPathObj();
            throw $e;
        }
    }

    /**
     * Find the Signature element that appendSignature() added to $parent.
     *
     * Only a ds:Signature child of $parent that was not one of its children
     * before the call qualifies. The node returned by appendSignature() is
     * preferred; otherwise exactly one new Signature child must exist.
     *
     * @param DOMNode $parent
     * @param \SplObjectStorage $priorChildren
     * @param mixed $returned
     * @return DOMElement|null
     */
    private function findAppendedSignature($parent, $priorChildren, $returned)
    {
        $isNewSignature = function ($node) use ($parent, $priorChildren) {
            return $node instanceof DOMElement
                && $node->parentNode === $parent
                && $node->localName === 'Signature'
                && $node->namespaceURI === self::XMLDSIGNS
                && ! isset($priorChildren[$node]);
        };
        if ($isNewSignature($returned)) {
            return $returned;
        }
        $found = array();
        foreach ($parent->childNodes as $child) {
            if ($isNewSignature($child)) {
                $found[] = $child;
            }
        }
        return count($found) === 1 ? $found[0] : null;
    }

    /**
     * Find the SignedInfo and SignatureMethod elements of sigNode for sign().
     *
     * @return array{0: DOMElement, 1: DOMElement}
     * @throws Exception
     */
    private function locateSignInfoForSign()
    {
        $xpath = $this->getXPathObj();
        if (! $xpath) {
            throw new Exception('Cannot locate signature context for sign');
        }
        $query = "./secdsig:SignedInfo";
        $nodeset = $xpath->query($query, $this->sigNode, false);
        $sInfo = ($nodeset !== false) ? $nodeset->item(0) : null;
        if (! $sInfo instanceof DOMElement) {
            throw new Exception('Cannot locate SignedInfo for sign');
        }
        $query = "./secdsig:SignatureMethod";
        $nodeset = $xpath->query($query, $sInfo, false);
        if ($nodeset === false || $nodeset->length !== 1) {
            throw new Exception('Invalid structure - Expected exactly one SignatureMethod element');
        }
        $sMethod = $nodeset->item(0);
        if (! $sMethod instanceof DOMElement) {
            throw new Exception('Invalid structure - Expected exactly one SignatureMethod element');
        }
        return array($sInfo, $sMethod);
    }

    /**
     * @param XMLSecurityKey $objKey
     * @param null|DOMNode $parent
     */
    public function appendKey(#[\SensitiveParameter] $objKey, $parent=null)
    {
        $objKey->serializeKey($parent);
    }


    /**
     * This function inserts the signature element.
     *
     * The signature element will be appended to the element, unless $beforeNode is specified. If $beforeNode
     * is specified, the signature element will be inserted as the last element before $beforeNode.
     *
     * @param DOMNode $node       The node the signature element should be inserted into.
     * @param DOMNode $beforeNode The node the signature element should be located before.
     *
     * @return DOMNode The signature element node
     */
    public function insertSignature($node, $beforeNode = null)
    {

        $document = $node->ownerDocument;
        $signatureElement = $document->importNode($this->sigNode, true);

        if ($beforeNode == null) {
            return $node->insertBefore($signatureElement);
        } else {
            return $node->insertBefore($signatureElement, $beforeNode);
        }
    }

    /**
     * @param DOMNode $parentNode
     * @param bool $insertBefore
     * @return DOMNode
     */
    public function appendSignature($parentNode, $insertBefore = false)
    {
        $beforeNode = $insertBefore ? $parentNode->firstChild : null;
        return $this->insertSignature($parentNode, $beforeNode);
    }

    /**
     * @param string $cert
     * @param bool $isPEMFormat
     * @return string
     */
    public static function get509XCert($cert, $isPEMFormat=true)
    {
        $certs = self::staticGet509XCerts($cert, $isPEMFormat);
        if (! empty($certs)) {
            return $certs[0];
        }
        return '';
    }

    /**
     * @param string $certs
     * @param bool $isPEMFormat
     * @return array
     */
    public static function staticGet509XCerts($certs, $isPEMFormat=true)
    {
        if ($isPEMFormat) {
            $data = '';
            $certlist = array();
            $arCert = explode("\n", $certs);
            $inData = false;
            foreach ($arCert AS $curData) {
                if (! $inData) {
                    if (strncmp($curData, '-----BEGIN CERTIFICATE', 22) == 0) {
                        $inData = true;
                    }
                } else {
                    if (strncmp($curData, '-----END CERTIFICATE', 20) == 0) {
                        $inData = false;
                        $certlist[] = $data;
                        $data = '';
                        continue;
                    }
                    $data .= trim($curData);
                }
            }
            return $certlist;
        } else {
            return array($certs);
        }
    }

    /**
     * Fetch a certificate from a URL.
     *
     * Only http/https are permitted by default; file:// must be explicitly
     * enabled via $options['allow_file_scheme']. For http/https the host is
     * resolved through A/AAAA lookups. A CNAME-only answer leads to up to
     * CERT_URL_MAX_ALIAS_DEPTH additional lookups for the alias target, and
     * every resulting address must pass isPublicIpAddress(); if the lookup
     * fails, ends without addresses, or any answer is refused, nothing is
     * opened. The
     * connection is made to an address that passed the check, the original
     * host is kept for the HTTP Host header and for TLS certificate
     * verification, and HTTP redirects are disabled. The http/https response
     * body is limited to MAX_REMOTE_CERT_BYTES; a longer body throws an
     * Exception.
     *
     * TLS identity: for a DNS host name, the certificate is verified against
     * that name (with one trailing dot removed) and that form is sent as
     * SNI. The HTTP Host header keeps a trailing dot when the URL has one.
     * For an IP literal, the certificate is verified against the IP address
     * and no SNI is sent.
     *
     * @param string $url
     * @param null|array $options
     * @return string
     * @throws Exception
     */
    private static function fetchCertFromURL($url, $options = null)
    {
        $allowFile = is_array($options) && ! empty($options['allow_file_scheme']);
        $parts = parse_url($url);
        if ($parts === false || empty($parts['scheme'])) {
            throw new Exception('Invalid certificate URL');
        }
        $scheme = strtolower($parts['scheme']);

        if ($scheme === 'file') {
            if (! $allowFile) {
                throw new Exception('file:// certificate URLs are disabled');
            }
            $data = file_get_contents($url);
            if ($data === false) {
                throw new Exception('Unable to load certificate from URL');
            }
            return $data;
        }

        if ($scheme !== 'http' && $scheme !== 'https') {
            throw new Exception('Unsupported certificate URL scheme');
        }

        $rawHost = isset($parts['host']) ? $parts['host'] : '';
        $bracketed = strlen($rawHost) > 1 && $rawHost[0] === '[' && substr($rawHost, -1) === ']';
        if ($bracketed) {
            /* A bracketed host must be an IPv6 literal (RFC 3986 section 3.2.2). */
            $host = substr($rawHost, 1, -1);
            $binary = @inet_pton($host);
            if ($binary === false || strlen($binary) !== 16) {
                throw new Exception('Certificate URL host is not allowed');
            }
            /* Canonical text form of the same address. */
            $host = inet_ntop($binary);
            $isIpLiteral = true;
        } else {
            $host = strtolower($rawHost);
            if ($host === '' || strpbrk($host, '[]') !== false) {
                throw new Exception('Certificate URL host is not allowed');
            }
            $binary = (strpos($host, ':') === false) ? @inet_pton($host) : false;
            $isIpLiteral = ($binary !== false && strlen($binary) === 4);
            if (! $isIpLiteral && strpos($host, ':') !== false) {
                throw new Exception('Certificate URL host is not allowed');
            }
        }

        $ips = self::assertPublicHost($host, $isIpLiteral);

        /*
         * Pin the connection to an address that passed the check, so a second
         * lookup between the check and the connection cannot change the
         * destination. For an IPv4-mapped or IPv4-compatible IPv6 address
         * the validated embedded IPv4 address is dialed.
         */
        $pinnedIp = $ips[0];
        $defaultPort = ($scheme === 'https') ? 443 : 80;
        $port = isset($parts['port']) ? (int) $parts['port'] : $defaultPort;
        $path = isset($parts['path']) ? $parts['path'] : '/';
        if (isset($parts['query'])) {
            $path .= '?'.$parts['query'];
        }
        if (strpos($pinnedIp, ':') !== false) {
            $authority = '['.$pinnedIp.']:'.$port;
        } else {
            $authority = $pinnedIp.':'.$port;
        }
        $fetchUrl = $scheme.'://'.$authority.$path;

        /* RFC 9110 section 7.2: bracket IPv6 literals, keep a non-default port. */
        $hostHeader = (strpos($host, ':') !== false) ? '['.$host.']' : $host;
        if ($port !== $defaultPort) {
            $hostHeader .= ':'.$port;
        }

        /*
         * TLS identity is the URL host, not the alias target or the pinned
         * address. RFC 6066: the SNI host name omits a trailing dot.
         */
        $tlsName = $isIpLiteral ? $host : self::normalizeCertUrlName($host);

        $headers = 'Host: '.$hostHeader."\r\n";
        $streamOpts = array(
            'follow_location' => 0,
            'max_redirects' => 0,
            'timeout' => 10,
            'header' => $headers,
        );
        $sslOpts = array(
            'peer_name' => $tlsName,
            'SNI_enabled' => ! $isIpLiteral,
            'verify_peer' => true,
            'verify_peer_name' => true,
        );
        $context = stream_context_create(array(
            'http' => $streamOpts,
            'https' => $streamOpts,
            'ssl' => $sslOpts,
        ));
        $handle = fopen($fetchUrl, 'rb', false, $context);
        if ($handle === false) {
            throw new Exception('Unable to load certificate from URL');
        }
        try {
            /*
             * Read at most one byte past the limit: that byte alone shows the
             * body is too large. The rest of the body is never read; PHP's
             * stream layer fetches in chunks of at most 8192 bytes.
             */
            $data = stream_get_contents($handle, self::MAX_REMOTE_CERT_BYTES + 1);
        } finally {
            fclose($handle);
        }
        if ($data === false) {
            throw new Exception('Unable to load certificate from URL');
        }
        if (strlen($data) > self::MAX_REMOTE_CERT_BYTES) {
            throw new Exception('Remote certificate exceeds the maximum size of '.self::MAX_REMOTE_CERT_BYTES.' bytes');
        }
        return $data;
    }

    /**
     * Ensure a host resolves only to addresses accepted by isPublicIpAddress().
     *
     * @param string $host Host name, IPv4 literal, or canonical IPv6 literal
     *                     without brackets.
     * @param bool $isIpLiteral True when $host is an IP literal from the URL.
     * @return string[] Addresses to connect to, in resolver order. An
     *                  IPv4-mapped or IPv4-compatible IPv6 address is returned
     *                  as its embedded IPv4 address.
     * @throws Exception when the host cannot be resolved or any answer is
     *                   refused.
     */
    private static function assertPublicHost($host, $isIpLiteral = false)
    {
        if ($isIpLiteral) {
            $ips = array($host);
        } else {
            $ips = self::resolveCertUrlHost($host);
        }

        if (! is_array($ips) || empty($ips)) {
            throw new Exception('Unable to resolve certificate URL host');
        }

        $dial = array();
        foreach ($ips as $ip) {
            $address = self::publicDialAddress($ip);
            if ($address === null) {
                throw new Exception('Certificate URL host is not allowed');
            }
            $dial[] = $address;
        }

        return array_values(array_unique($dial));
    }

    /**
     * Lowercase a DNS name and strip one trailing dot, for comparison and
     * loop detection.
     *
     * @param string $name
     * @return string
     */
    private static function normalizeCertUrlName($name)
    {
        $name = strtolower($name);
        if ($name !== '' && substr($name, -1) === '.') {
            $name = substr($name, 0, -1);
        }
        return $name;
    }

    /**
     * Return $name as an absolute DNS name (lowercase, with a trailing dot)
     * for a follow-up lookup of a CNAME target.
     *
     * @param string $name
     * @return string
     */
    private static function absoluteCertUrlName($name)
    {
        $name = strtolower($name);
        if ($name !== '' && substr($name, -1) !== '.') {
            $name .= '.';
        }
        return $name;
    }

    /**
     * Resolve a host name to its A and AAAA addresses.
     *
     * The first lookup uses the URL host as supplied, after lowercasing,
     * without adding a trailing dot. When the answer holds addresses, all
     * of them are returned immediately. When it holds only an alias
     * (CNAME), the alias target is looked up as an absolute name, for up
     * to CERT_URL_MAX_ALIAS_DEPTH additional lookups. Comparison and loop
     * detection use the lowercase name without a trailing dot. On the first
     * lookup of a relative name (no trailing dot), a CNAME whose owner is
     * that name plus a suffix is also followed, and that owner is recorded
     * for loop detection. A
     * failed lookup, an answer with neither addresses nor an alias, a loop,
     * or too many additional lookups leave the list empty so the caller
     * refuses the fetch. There is no fallback to another resolver.
     *
     * @param string $host
     * @return string[] Every final address found for the name.
     */
    private static function resolveCertUrlHost($host)
    {
        $name = strtolower($host);
        $initialIsRelative = ($name === '' || substr($name, -1) !== '.');
        $seen = array(self::normalizeCertUrlName($name) => true);

        for ($depth = 0; $depth <= self::CERT_URL_MAX_ALIAS_DEPTH; $depth++) {
            if (self::$certUrlResolver !== null) {
                $records = call_user_func(self::$certUrlResolver, $name);
            } else {
                $records = @dns_get_record($name, DNS_A | DNS_AAAA | DNS_CNAME);
            }
            if (! is_array($records)) {
                return array();
            }

            $ips = array();
            $exactAlias = null;
            $suffixAlias = null;
            $suffixOwner = null;
            $current = self::normalizeCertUrlName($name);
            $allowSuffix = ($depth === 0 && $initialIsRelative);
            foreach ($records as $record) {
                if (! is_array($record)) {
                    continue;
                }
                if (! empty($record['ip'])) {
                    $ips[] = $record['ip'];
                }
                if (! empty($record['ipv6'])) {
                    $ips[] = $record['ipv6'];
                }
                if (isset($record['type'], $record['target']) && $record['type'] === 'CNAME'
                    && is_string($record['target']) && $record['target'] !== '') {
                    $owner = isset($record['host']) && is_string($record['host'])
                        ? self::normalizeCertUrlName($record['host'])
                        : $current;
                    if ($owner === $current) {
                        if ($exactAlias === null) {
                            $exactAlias = $record['target'];
                        }
                    } elseif ($allowSuffix && $current !== '' && str_starts_with($owner, $current.'.')) {
                        if ($suffixAlias === null) {
                            $suffixAlias = $record['target'];
                            $suffixOwner = $owner;
                        }
                    }
                }
            }
            if (! empty($ips)) {
                return $ips;
            }
            if ($exactAlias !== null) {
                $alias = $exactAlias;
            } elseif ($suffixAlias !== null) {
                $alias = $suffixAlias;
                $seen[$suffixOwner] = true;
            } else {
                return array();
            }
            $normalized = self::normalizeCertUrlName($alias);
            if ($normalized === '' || isset($seen[$normalized])) {
                return array();
            }
            $seen[$normalized] = true;
            $name = self::absoluteCertUrlName($alias);
        }
        return array();
    }

    /**
     * Return true when $ip is an address that certificate URL fetches may
     * connect to.
     *
     * @param string $ip
     * @return bool
     */
    private static function isPublicIpAddress($ip)
    {
        return self::publicDialAddress($ip) !== null;
    }

    /**
     * Classify an address for certificate URL fetches.
     *
     * The rules are applied in this order and the first one that applies
     * decides:
     *
     * 1. The IPv6 unspecified (::) and loopback (::1) addresses are refused.
     * 2. IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) IPv6
     *    addresses are judged by their embedded IPv4 address under rule 4.
     *    When accepted, the embedded IPv4 address is the one connected to.
     * 3. Other IPv6 addresses must be in 2000::/3, the IPv6 global-unicast
     *    range. Individual allocations within that range are recorded in a
     *    separate IANA registry that this library does not track. Addresses
     *    outside 2000::/3 are refused; this covers the unique-local,
     *    link-local, multicast, discard-only, SRv6 SID and reserved blocks,
     *    and the standard NAT64 prefixes 64:ff9b::/96 and 64:ff9b:1::/48.
     *    Inside 2000::/3, CERT_URL_IPV6_TABLE applies; it refuses, among
     *    others, 6to4 (2002::/16), Teredo (2001::/32) and both documentation
     *    prefixes (2001:db8::/32, 3fff::/20). A network-specific NAT64
     *    prefix that an operator places inside its own global-unicast space
     *    cannot be identified by a static table and is treated as any other
     *    global-unicast address.
     * 4. IPv4 addresses are judged by CERT_URL_IPV4_TABLE: the IANA IPv4
     *    Special-Purpose Address Registry entries, plus multicast
     *    (224.0.0.0/4). An address that matches no entry is accepted.
     *
     * In both tables the most specific matching prefix decides, so a block
     * the registry marks globally reachable inside a refused parent block
     * (for example 192.0.0.9/32 inside 192.0.0.0/24) is accepted. Prefixes
     * are compared bit by bit on the inet_pton() bytes.
     *
     * @param string $ip
     * @return null|string The address to connect to (canonical text form),
     *                     or null when the address is refused.
     */
    private static function publicDialAddress($ip)
    {
        if (! is_string($ip) || $ip === '') {
            return null;
        }
        $binary = @inet_pton($ip);
        if ($binary === false) {
            return null;
        }
        if (strlen($binary) === 4) {
            return self::addressAllowed($binary, self::CERT_URL_IPV4_TABLE) ? inet_ntop($binary) : null;
        }
        if (strlen($binary) !== 16) {
            return null;
        }

        $zero12 = str_repeat("\x00", 12);
        /* Rule 1. */
        if ($binary === $zero12."\x00\x00\x00\x00" || $binary === $zero12."\x00\x00\x00\x01") {
            return null;
        }
        /* Rule 2. */
        $prefix = substr($binary, 0, 12);
        if ($prefix === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" || $prefix === $zero12) {
            $v4 = substr($binary, 12);
            return self::addressAllowed($v4, self::CERT_URL_IPV4_TABLE) ? inet_ntop($v4) : null;
        }
        /* Rule 3. */
        if (! self::prefixMatches($binary, "\x20", 3)) {
            return null;
        }
        return self::addressAllowed($binary, self::CERT_URL_IPV6_TABLE) ? inet_ntop($binary) : null;
    }

    /**
     * Apply a CIDR table: the most specific matching entry decides, and an
     * address that matches no entry is allowed.
     *
     * @param string $binary Address bytes from inet_pton().
     * @param array $table
     * @return bool
     */
    private static function addressAllowed($binary, array $table)
    {
        $bestLength = -1;
        $allowed = true;
        foreach ($table as $entry) {
            list($network, $length) = explode('/', $entry[0]);
            $length = (int) $length;
            if ($length <= $bestLength) {
                continue;
            }
            $networkBinary = inet_pton($network);
            if ($networkBinary === false || strlen($networkBinary) !== strlen($binary)) {
                continue;
            }
            if (self::prefixMatches($binary, $networkBinary, $length)) {
                $bestLength = $length;
                $allowed = $entry[1];
            }
        }
        return $allowed;
    }

    /**
     * True when the first $length bits of $binary equal those of $network.
     *
     * @param string $binary
     * @param string $network
     * @param int $length
     * @return bool
     */
    private static function prefixMatches($binary, $network, $length)
    {
        $bytes = intdiv($length, 8);
        $bits = $length % 8;
        if ($bytes > 0 && strncmp($binary, $network, $bytes) !== 0) {
            return false;
        }
        if ($bits === 0) {
            return true;
        }
        $mask = (0xff << (8 - $bits)) & 0xff;
        return (ord($binary[$bytes]) & $mask) === (ord($network[$bytes]) & $mask);
    }

    /**
     * @param DOMNode $parentRef
     * @param string $cert
     * @param bool $isPEMFormat
     * @param bool $isURL
     * @param null|DOMXPath $xpath
     * @param null|array $options
     * @throws Exception
     */
    public static function staticAdd509Cert($parentRef, $cert, $isPEMFormat=true, $isURL=false, $xpath=null, $options=null)
    {
        if ($isURL) {
            $cert = self::fetchCertFromURL($cert, $options);
        }
        if (! $parentRef instanceof DOMElement) {
            throw new Exception('Invalid parent Node parameter');
        }
        $baseDoc = $parentRef->ownerDocument;

        if (empty($xpath)) {
            $xpath = new DOMXPath($parentRef->ownerDocument);
            $xpath->registerNamespace('secdsig', self::XMLDSIGNS);
        }

        $query = "./secdsig:KeyInfo";
        $nodeset = $xpath->query($query, $parentRef, false);
        $keyInfo = $nodeset->item(0);
        $dsig_pfx = '';
        if (! $keyInfo) {
            $pfx = $parentRef->lookupPrefix(self::XMLDSIGNS);
            if (! empty($pfx)) {
                $dsig_pfx = $pfx.":";
            }
            $inserted = false;
            $keyInfo = $baseDoc->createElementNS(self::XMLDSIGNS, $dsig_pfx.'KeyInfo');

            $query = "./secdsig:Object";
            $nodeset = $xpath->query($query, $parentRef, false);
            if ($sObject = $nodeset->item(0)) {
                $sObject->parentNode->insertBefore($keyInfo, $sObject);
                $inserted = true;
            }

            if (! $inserted) {
                $parentRef->appendChild($keyInfo);
            }
        } else {
            $pfx = $keyInfo->lookupPrefix(self::XMLDSIGNS);
            if (! empty($pfx)) {
                $dsig_pfx = $pfx.":";
            }
        }

        // Add all certs if there are more than one
        $certs = self::staticGet509XCerts($cert, $isPEMFormat);

        // Attach X509 data node
        $x509DataNode = $baseDoc->createElementNS(self::XMLDSIGNS, $dsig_pfx.'X509Data');
        $keyInfo->appendChild($x509DataNode);

        $issuerSerial = false;
        $subjectName = false;
        if (is_array($options)) {
            if (! empty($options['issuerSerial'])) {
                $issuerSerial = true;
            }
            if (! empty($options['subjectName'])) {
                $subjectName = true;
            }
        }

        // Attach all certificate nodes and any additional data
        foreach ($certs as $X509Cert) {
            if ($issuerSerial || $subjectName) {
                $pem = "-----BEGIN CERTIFICATE-----\n".chunk_split($X509Cert, 64, "\n")."-----END CERTIFICATE-----\n";
                $x509 = new X509();
                if ($certData = $x509->loadX509($pem)) {
                    if ($subjectName) {
                        $subjectNameValue = self::getX509NameString($x509, false);
                        if ($subjectNameValue !== null) {
                            /* A text node, so that & and < in a name are escaped. */
                            $x509SubjectNode = $baseDoc->createElementNS(self::XMLDSIGNS, $dsig_pfx.'X509SubjectName');
                            $x509SubjectNode->appendChild($baseDoc->createTextNode($subjectNameValue));
                            $x509DataNode->appendChild($x509SubjectNode);
                        }
                    }
                    if ($issuerSerial) {
                        $issuerName = self::getX509NameString($x509, true);
                        $serialNumber = self::getX509SerialNumber($certData);
                        if ($issuerName !== null && $serialNumber !== null) {
                            $x509IssuerNode = $baseDoc->createElementNS(self::XMLDSIGNS, $dsig_pfx.'X509IssuerSerial');
                            $x509DataNode->appendChild($x509IssuerNode);

                            $x509Node = $baseDoc->createElementNS(self::XMLDSIGNS, $dsig_pfx.'X509IssuerName');
                            $x509Node->appendChild($baseDoc->createTextNode($issuerName));
                            $x509IssuerNode->appendChild($x509Node);
                            $x509Node = $baseDoc->createElementNS(self::XMLDSIGNS, $dsig_pfx.'X509SerialNumber', $serialNumber);
                            $x509IssuerNode->appendChild($x509Node);
                        }
                    }
                }

            }
            $x509CertNode = $baseDoc->createElementNS(self::XMLDSIGNS, $dsig_pfx.'X509Certificate', $X509Cert);
            $x509DataNode->appendChild($x509CertNode);
        }
    }

    /**
     * Attribute names that differ between phpseclib and openssl_x509_parse().
     * Earlier versions printed the OpenSSL names.
     */
    private const X509_NAME_ALIASES = array(
        'givenName' => 'GN',
        'streetAddress' => 'street',
        'jurisdictionLocalityName' => 'jurisdictionL',
        'jurisdictionOfIncorporationStateOrProvinceName' => 'jurisdictionST',
        'jurisdictionOfIncorporationCountryName' => 'jurisdictionC',
        '0.9.2342.19200300.100.1.1' => 'UID',
        '0.9.2342.19200300.100.1.25' => 'DC',
    );

    /**
     * Format an X.509 DN in openssl_x509_parse-compatible reverse RDN order.
     *
     * Every attribute is included, also the second and later attributes of a
     * multi-valued RDN (for example CN=Alice+OU=Eng), which getDN() with
     * DN_OPENSSL leaves out.
     *
     * @param X509 $x509
     * @param bool $issuer
     * @return string|null
     */
    private static function getX509NameString(X509 $x509, $issuer)
    {
        $dn = $issuer ? $x509->getIssuerDN(X509::DN_ARRAY) : $x509->getDN(X509::DN_ARRAY);
        if (! is_array($dn) || empty($dn['rdnSequence']) || ! is_array($dn['rdnSequence'])) {
            return null;
        }

        $dnArray = array();
        foreach ($dn['rdnSequence'] as $rdn) {
            foreach ($rdn as $attribute) {
                $single = $x509->getDN(X509::DN_OPENSSL, array('rdnSequence' => array(array($attribute))));
                if (! is_array($single)) {
                    continue;
                }
                foreach ($single as $name => $value) {
                    if ($value === '' && isset($attribute['value']) && is_array($attribute['value'])) {
                        $raw = reset($attribute['value']);
                        if (is_string($raw)) {
                            $value = $raw;
                        }
                    }
                    $name = self::X509_NAME_ALIASES[$name] ?? $name;
                    $dnArray[$name] = isset($dnArray[$name])
                        ? array_merge((array) $dnArray[$name], array($value))
                        : $value;
                }
            }
        }
        if (empty($dnArray)) {
            return null;
        }

        $parts = array();
        foreach ($dnArray as $key => $value) {
            if (is_array($value)) {
                foreach ($value as $valueElement) {
                    array_unshift($parts, "$key=$valueElement");
                }
            } else {
                array_unshift($parts, "$key=$value");
            }
        }
        return implode(',', $parts);
    }

    /**
     * @param array $certData
     * @return string|null
     */
    private static function getX509SerialNumber(array $certData)
    {
        if (! isset($certData['tbsCertificate']['serialNumber'])) {
            return null;
        }
        $serial = $certData['tbsCertificate']['serialNumber'];
        if (is_object($serial) && method_exists($serial, 'toString')) {
            return $serial->toString();
        }
        return (string) $serial;
    }

    /**
     * @param string $cert
     * @param bool $isPEMFormat
     * @param bool $isURL
     * @param null|array $options
     */
    public function add509Cert($cert, $isPEMFormat=true, $isURL=false, $options=null)
    {
        $xpath = $this->getXPathObj();
        if (! $xpath) {
            throw new Exception('Cannot locate signature context for add509Cert');
        }
        static::staticAdd509Cert($this->sigNode, $cert, $isPEMFormat, $isURL, $xpath, $options);
    }

    /**
     * Add an ECKeyValue element (XML Signature 1.1) holding the public key of
     * an EC key to the KeyInfo.
     *
     * The KeyInfo element will be created if one does not exist in the document.
     *
     * @param XMLSecurityKey $objKey EC certificate, public key or private key.
     * @return DOMNode The KeyInfo element node
     * @throws Exception
     */
    public function addECKeyValue(#[\SensitiveParameter] $objKey)
    {
        $ecData = $objKey->getECPublicKeyData();
        $baseDoc = $this->sigNode->ownerDocument;

        $keyValue = $this->createNewSignNode('KeyValue');
        $ecKeyValue = $baseDoc->createElementNS(self::XMLDSIG11NS, 'dsig11:ECKeyValue');
        $keyValue->appendChild($ecKeyValue);

        $namedCurve = $baseDoc->createElementNS(self::XMLDSIG11NS, 'dsig11:NamedCurve');
        $namedCurve->setAttribute('URI', 'urn:oid:'.$ecData['oid']);
        $ecKeyValue->appendChild($namedCurve);

        $publicKey = $baseDoc->createElementNS(self::XMLDSIG11NS, 'dsig11:PublicKey', base64_encode($ecData['point']));
        $ecKeyValue->appendChild($publicKey);

        return $this->appendToKeyInfo($keyValue);
    }

    /**
     * This function appends a node to the KeyInfo.
     *
     * The KeyInfo element will be created if one does not exist in the document.
     *
     * @param DOMNode $node The node to append to the KeyInfo.
     *
     * @return DOMNode The KeyInfo element node
     */
    public function appendToKeyInfo($node)
    {
        $parentRef = $this->sigNode;
        $baseDoc = $parentRef->ownerDocument;

        $xpath = $this->getXPathObj();
        if (empty($xpath)) {
            $xpath = new DOMXPath($parentRef->ownerDocument);
            $xpath->registerNamespace('secdsig', self::XMLDSIGNS);
        }

        $query = "./secdsig:KeyInfo";
        $nodeset = $xpath->query($query, $parentRef, false);
        $keyInfo = $nodeset->item(0);
        if (! $keyInfo) {
            $dsig_pfx = '';
            $pfx = $parentRef->lookupPrefix(self::XMLDSIGNS);
            if (! empty($pfx)) {
                $dsig_pfx = $pfx.":";
            }
            $inserted = false;
            $keyInfo = $baseDoc->createElementNS(self::XMLDSIGNS, $dsig_pfx.'KeyInfo');

            $query = "./secdsig:Object";
            $nodeset = $xpath->query($query, $parentRef, false);
            if ($sObject = $nodeset->item(0)) {
                $sObject->parentNode->insertBefore($keyInfo, $sObject);
                $inserted = true;
            }

            if (! $inserted) {
                $parentRef->appendChild($keyInfo);
            }
        }

        $keyInfo->appendChild($node);

        return $keyInfo;
    }

    /**
     * This function retrieves an associative array of the validated nodes.
     *
     * The array will contain the id of the referenced node as the key and the node itself
     * as the value. Empty-URI references use numeric keys.
     *
     * Each value is the reference target. It may hold content outside the
     * transformed data that was digested. Callers using XPath filtering must
     * apply their own understanding of the transforms.
     *
     * Returns null when verification has not succeeded, and after a failed
     * verifyDocument(), validateReference(), or verify(). A successful
     * verify() leaves nodes recorded by validateReference() in place.
     *
     * Returns:
     *  An associative array of validated nodes or null if no nodes have been validated.
     *
     *  @return array<int|string, DOMNode>|null
     */
    public function getValidatedNodes()
    {
        return $this->validatedNodes;
    }
}
