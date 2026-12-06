<?php
namespace RobRichards\XMLSecLibs;

use DOMCharacterData;
use DOMComment;
use DOMDocument;
use DOMElement;
use DOMNode;
use DOMXPath;
use Exception;
use RobRichards\XMLSecLibs\Internal\KeyTransportAlgorithms;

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

class XMLSecEnc
{
    const template = "<xenc:EncryptedData xmlns:xenc='http://www.w3.org/2001/04/xmlenc#'>
   <xenc:CipherData>
      <xenc:CipherValue></xenc:CipherValue>
   </xenc:CipherData>
</xenc:EncryptedData>";

    const template_NOWS = "<xenc:EncryptedData xmlns:xenc='http://www.w3.org/2001/04/xmlenc#'><xenc:CipherData><xenc:CipherValue></xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>";

    const Element = 'http://www.w3.org/2001/04/xmlenc#Element';
    const Content = 'http://www.w3.org/2001/04/xmlenc#Content';
    const URI = 3;
    const XMLENCNS = 'http://www.w3.org/2001/04/xmlenc#';
    const XMLENC11NS = 'http://www.w3.org/2009/xmlenc11#';

    /**
     * Stable prefix of the exception encryptNode() and encryptReferences()
     * throw for an RSA-1.5 key when $allowRSA15KeyTransport is false.
     */
    const DIRECT_RSA15_ENCRYPTION_DISABLED = 'Direct RSA-1.5 encryption of EncryptedData is disabled';

    /** Maximum depth of EncryptedKey/RetrievalMethod resolution (DoS protection). */
    const MAX_KEYINFO_DEPTH = 10;

    /**
     * Recommended key-transport (asymmetric) algorithms. RSA-1.5 is excluded:
     * it is vulnerable to Bleichenbacher / XML-Encryption backward-compatibility
     * attacks and must be opted into explicitly.
     */
    const DEFAULT_KEY_ALGORITHMS = array(
        XMLSecurityKey::RSA_OAEP,
        XMLSecurityKey::RSA_OAEP_MGF1P,
    );

    /**
     * Data-encryption algorithms accepted by default ($allowedDataAlgorithms).
     * AES-128/192/256-GCM (XML Encryption 1.1). CBC modes are not included;
     * enableLegacyMode() adds them (see LEGACY_DATA_ALGORITHMS), or set
     * $allowedDataAlgorithms explicitly.
     */
    const DEFAULT_DATA_ALGORITHMS = array(
        XMLSecurityKey::AES128_GCM,
        XMLSecurityKey::AES192_GCM,
        XMLSecurityKey::AES256_GCM,
    );

    /** Data-encryption algorithms enableLegacyMode() adds to $allowedDataAlgorithms. */
    const LEGACY_DATA_ALGORITHMS = array(
        XMLSecurityKey::AES128_CBC,
        XMLSecurityKey::AES192_CBC,
        XMLSecurityKey::AES256_CBC,
        XMLSecurityKey::TRIPLEDES_CBC,
    );

    /**
     * Every key-transport algorithm this library supports. Assign it to
     * $allowedKeyAlgorithms to accept all of them explicitly. RSA-1.5 still
     * requires $allowRSA15KeyTransport.
     */
    const SUPPORTED_KEY_ALGORITHMS = array(
        ...self::DEFAULT_KEY_ALGORITHMS,
        XMLSecurityKey::RSA_1_5,
    );

    /**
     * Every symmetric data-encryption algorithm this library supports. Assign
     * it to $allowedDataAlgorithms to accept all of them explicitly.
     */
    const SUPPORTED_DATA_ALGORITHMS = array(
        ...self::DEFAULT_DATA_ALGORITHMS,
        ...self::LEGACY_DATA_ALGORITHMS,
    );

    /**
     * Allowlist of acceptable key-transport (asymmetric) algorithm URIs.
     * Defaults to DEFAULT_KEY_ALGORITHMS (RSA-OAEP only). Widen it explicitly
     * for other algorithms (SUPPORTED_KEY_ALGORITHMS lists all of them). The
     * property is always an array: assigning null throws a TypeError, and an
     * empty array allows no algorithm. RSA-1.5 additionally requires
     * $allowRSA15KeyTransport, regardless of this list.
     * @var array<int, string>
     */
    public array $allowedKeyAlgorithms = self::DEFAULT_KEY_ALGORITHMS;

    /**
     * Allowlist of acceptable symmetric data-encryption algorithm URIs.
     *
     * Applies to an EncryptedData whose EncryptionMethod is AES or 3DES.
     * Defaults to DEFAULT_DATA_ALGORITHMS (AES-GCM). enableLegacyMode() adds
     * the CBC algorithms; you can also add entries or set your own list
     * (SUPPORTED_DATA_ALGORITHMS lists all of them). The property is always
     * an array: assigning null throws a TypeError, and an empty array allows
     * no algorithm.
     *
     * An EncryptedData encrypted directly with an RSA key-transport algorithm
     * is governed by $allowedKeyAlgorithms and $allowRSA15KeyTransport, not
     * this list.
     *
     * @var array<int, string>
     */
    public array $allowedDataAlgorithms = self::DEFAULT_DATA_ALGORITHMS;

    /**
     * Whether RSA-1.5 (PKCS#1 v1.5) key transport is permitted on decryption.
     *
     * Denied by default: an attacker who chooses the EncryptedKey algorithm can
     * otherwise mount a Bleichenbacher adaptive chosen-ciphertext attack against
     * the private key. Set to true only for legacy interoperability, ideally
     * behind additional oracle protections.
     *
     * It also enables encryptNode() and encryptReferences() with an RSA-1.5
     * key, which encrypts the content directly with RSA-1.5 (no EncryptedKey).
     * That is send-only compatibility for a peer that requires it, such as
     * xmlseclibs 3.1.x: the built-in XMLSecurityKey cannot decrypt the result,
     * whatever this flag is set to (see
     * XMLSecurityKey::DIRECT_RSA15_DECRYPTION_UNSUPPORTED). encryptKey() does
     * not depend on this flag.
     * @var bool
     */
    public $allowRSA15KeyTransport = false;

    /** @var null|DOMDocument */
    private $encdoc = null;

    /** @var null|DOMNode  */
    private $rawNode = null;

    /** @var null|string */
    public $type = null;

    /** @var null|DOMElement */
    public $encKey = null;

    /** @var null|string Optional Id when embedding EncryptedKey in a Security header */
    public $guid = null;

    /**
     * @var array<string, array{node: DOMNode, type: string, encnode: DOMDocument|DOMElement|DOMNode, refuri: string}>
     */
    private $references = array();

    /** @var string */
    private $activeTemplate;

    /**
     * @param null|array{stripWhitespace?: bool} $options Optional flags; use 'stripWhitespace' => true for a compact template
     */
    public function __construct($options=null)
    {
        $stripWhitespace = false;
        if (is_array($options)) {
            $stripWhitespace = !isset($options['stripWhitespace']) ? false : (bool) $options['stripWhitespace'];
        }
        $this->activeTemplate = $stripWhitespace ? self::template_NOWS : self::template;
        $this->_resetTemplate();
    }

    /**
     * Restore pre-4.0 interoperability defaults for XML Encryption decryption.
     *
     * Use this only when you must decrypt payloads that use RSA-1.5 key
     * transport or CBC data encryption. Prefer migrating senders to RSA-OAEP
     * and AES-GCM and then removing the call.
     *
     * Enables RSA-1.5 key transport and adds it to $allowedKeyAlgorithms when
     * that allowlist. Adds LEGACY_DATA_ALGORITHMS to $allowedDataAlgorithms.
     * Entries already present are not duplicated. Assigning either list
     * afterwards replaces it, so call this after configuring them.
     *
     * This does NOT undo checks that are always enforced (uniform decryption
     * error messages, DOCTYPE rejection in decrypted XML, EncryptedKey
     * recursion depth bound, ISO 10126 pad-length validation).
     *
     * Setting $allowRSA15KeyTransport also permits direct RSA-1.5 encryption
     * in encryptNode() (send-only). It does not restore decryption of
     * EncryptedData encrypted directly with RSA-1.5: the built-in key
     * implementation does not support it (see
     * XMLSecurityKey::DIRECT_RSA15_DECRYPTION_UNSUPPORTED). RSA-1.5
     * EncryptedKey decryption is enabled as before.
     *
     * @return $this
     */
    public function enableLegacyMode()
    {
        $this->allowRSA15KeyTransport = true;
        if (! in_array(XMLSecurityKey::RSA_1_5, $this->allowedKeyAlgorithms, true)) {
            $this->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
        }
        foreach (self::LEGACY_DATA_ALGORITHMS as $algorithm) {
            if (! in_array($algorithm, $this->allowedDataAlgorithms, true)) {
                $this->allowedDataAlgorithms[] = $algorithm;
            }
        }
        return $this;
    }

    /**
     * @return void
     */
    private function _resetTemplate()
    {
        $this->encdoc = new DOMDocument();
        $this->encdoc->loadXML($this->activeTemplate);
    }

    /**
     * @param string $name
     * @param DOMNode $node
     * @param string $type
     * @return void
     * @throws Exception
     */
    public function addReference($name, $node, $type)
    {
        if (! $node instanceof DOMNode) {
            throw new Exception('$node is not of type DOMNode');
        }
        $curencdoc = $this->encdoc;
        $this->_resetTemplate();
        $encdoc = $this->encdoc;
        $this->encdoc = $curencdoc;
        if ($encdoc === null || $encdoc->documentElement === null) {
            throw new Exception('Error locating EncryptedData element within template');
        }
        $refuri = XMLSecurityDSig::generateGUID();
        $element = $encdoc->documentElement;
        $element->setAttribute("Id", $refuri);
        $this->references[$name] = array("node" => $node, "type" => $type, "encnode" => $encdoc, "refuri" => $refuri);
    }

    /**
     * @param DOMNode $node
     * @return void
     */
    public function setNode($node)
    {
        $this->rawNode = $node;
    }

    /**
     * Encrypt the selected node with the given key.
     *
     * @param XMLSecurityKey $objKey  The encryption key and algorithm.
     * @param bool           $replace Whether the encrypted node should be replaced in the original tree. Default is true.
     * @throws Exception
     *
     * @return DOMElement|DOMDocument  The <xenc:EncryptedData> element, or the encryption
     *                                 document when replacing a document node.
     */
    public function encryptNode(#[\SensitiveParameter] $objKey, $replace = true)
    {
        $data = '';
        if (empty($this->rawNode)) {
            throw new Exception('Node to encrypt has not been set');
        }
        if (! $objKey instanceof XMLSecurityKey) {
            throw new Exception('Invalid Key');
        }
        KeyTransportAlgorithms::assertEncryptionAlgorithm($objKey);
        $this->assertDirectEncryptionAllowed($objKey);
        if ($this->encdoc === null) {
            throw new Exception('Encryption template has not been initialized');
        }
        $doc = $this->rawNode->ownerDocument;
        if ($doc === null) {
            if ($this->rawNode instanceof DOMDocument) {
                $doc = $this->rawNode;
            } else {
                throw new Exception('Cannot resolve owner document for encryption');
            }
        }
        $xPath = new DOMXPath($this->encdoc);
        $xPath->registerNamespace('xenc', self::XMLENCNS);
        $objList = $xPath->query('/xenc:EncryptedData/xenc:CipherData/xenc:CipherValue', null, false);
        if ($objList === false) {
            throw new Exception('Error locating CipherValue element within template');
        }
        $cipherValue = $objList->item(0);
        if ($cipherValue == null) {
            throw new Exception('Error locating CipherValue element within template');
        }
        $root = $this->encdoc->documentElement;
        if ($root === null) {
            throw new Exception('Error locating EncryptedData element within template');
        }
        $typeUri = null;
        switch ($this->type) {
            case (self::Element):
                $data = self::serializeInContext($doc, $this->rawNode, true);
                if ($data === false) {
                    throw new Exception('Error serializing node for encryption');
                }
                $typeUri = self::Element;
                break;
            case (self::Content):
                $children = $this->rawNode->childNodes;
                foreach ($children AS $child) {
                    $childXml = self::serializeInContext($doc, $child, false);
                    if ($childXml === false) {
                        throw new Exception('Error serializing node for encryption');
                    }
                    $data .= $childXml;
                }
                $typeUri = self::Content;
                break;
            default:
                throw new Exception('Type is currently not supported');
        }

        $encMethod = $this->encdoc->createElementNS(self::XMLENCNS, 'xenc:EncryptionMethod');
        if ($encMethod === false) {
            throw new Exception('Error creating EncryptionMethod element');
        }
        $encMethod->setAttribute('Algorithm', $objKey->getAlgorithm());
        $this->appendOAEPParameters($encMethod, $objKey);
        if ($cipherValue->parentNode === null || $cipherValue->parentNode->parentNode === null) {
            throw new Exception('Error locating CipherData element within template');
        }

        /* Check what replacement needs before changing the template. */
        if ($replace) {
            if ($this->type === self::Element) {
                if ($this->rawNode->nodeType != XML_DOCUMENT_NODE && $this->rawNode->parentNode === null) {
                    throw new Exception('Cannot replace node without a parent');
                }
            } elseif ($this->rawNode->ownerDocument === null) {
                throw new Exception('Cannot resolve owner document for encryption');
            }
        }

        /* Encrypt before changing the template, so a failed call leaves it reusable
         * and leaves Type, EncryptionMethod and CipherValue from an earlier call as they were. */
        $encrypted = $objKey->encryptData($data);
        if (! is_string($encrypted)) {
            throw new Exception('Failure encrypting Data');
        }

        /* Record the template state so it can be restored if replacement fails. */
        $prevType = $root->hasAttribute('Type') ? $root->getAttribute('Type') : null;
        $prevCipherValue = $cipherValue->textContent;
        $prevMethods = array();
        $child = $root->firstChild;
        while ($child !== null) {
            $next = $child->nextSibling;
            if ($child instanceof DOMElement
                && $child->localName === 'EncryptionMethod'
                && $child->namespaceURI === self::XMLENCNS) {
                $prevMethods[] = array($child, $next);
                $root->removeChild($child);
            }
            $child = $next;
        }
        $root->setAttribute('Type', $typeUri);
        $root->insertBefore($encMethod, $root->firstChild);
        $cipherValue->textContent = base64_encode($encrypted);

        if (! $replace) {
            return $root;
        }
        try {
            return $this->replaceWithEncryptedData($root);
        } catch (\Throwable $e) {
            if ($encMethod->parentNode === $root) {
                $root->removeChild($encMethod);
            }
            foreach (array_reverse($prevMethods) as $entry) {
                list($method, $next) = $entry;
                if ($next !== null && $next->parentNode === $root) {
                    $root->insertBefore($method, $next);
                } else {
                    $root->appendChild($method);
                }
            }
            if ($prevType === null) {
                $root->removeAttribute('Type');
            } else {
                $root->setAttribute('Type', $prevType);
            }
            $cipherValue->textContent = $prevCipherValue;
            throw $e;
        }
    }

    /**
     * Put the EncryptedData element in place of the node being encrypted.
     *
     * @param DOMElement $root The EncryptedData element of the template.
     * @return DOMElement|DOMDocument
     * @throws Exception
     */
    private function replaceWithEncryptedData(DOMElement $root)
    {
        switch ($this->type) {
            case (self::Element):
                if ($this->rawNode->nodeType == XML_DOCUMENT_NODE) {
                    return $this->encdoc;
                }
                $ownerDoc = $this->rawNode->ownerDocument;
                if ($ownerDoc === null) {
                    throw new Exception('Cannot resolve owner document for encryption');
                }
                $importEnc = $ownerDoc->importNode($root, true);
                if (! $importEnc instanceof DOMElement) {
                    throw new Exception('Error importing EncryptedData element');
                }
                if ($this->rawNode->parentNode === null) {
                    throw new Exception('Cannot replace node without a parent');
                }
                $this->rawNode->parentNode->replaceChild($importEnc, $this->rawNode);
                return $importEnc;
            case (self::Content):
                $ownerDoc = $this->rawNode->ownerDocument;
                if ($ownerDoc === null) {
                    throw new Exception('Cannot resolve owner document for encryption');
                }
                $importEnc = $ownerDoc->importNode($root, true);
                if (! $importEnc instanceof DOMElement) {
                    throw new Exception('Error importing EncryptedData element');
                }
                while ($this->rawNode->firstChild) {
                    $this->rawNode->removeChild($this->rawNode->firstChild);
                }
                $this->rawNode->appendChild($importEnc);
                return $importEnc;
            default:
                throw new Exception('Type is currently not supported');
        }
    }

    /**
     * @param XMLSecurityKey $objKey
     * @return void
     * @throws Exception
     */
    public function encryptReferences(#[\SensitiveParameter] $objKey)
    {
        if (count($this->references) === 0) {
            return;
        }
        if (! $objKey instanceof XMLSecurityKey) {
            throw new Exception('Invalid Key');
        }
        /* Reject a non-encryption key before any reference template is selected. */
        KeyTransportAlgorithms::assertEncryptionAlgorithm($objKey);
        $this->assertDirectEncryptionAllowed($objKey);

        $curRawNode = $this->rawNode;
        $curType = $this->type;
        $curEncDoc = $this->encdoc;
        try {
            foreach ($this->references AS $name => $reference) {
                if (! $reference["encnode"] instanceof DOMDocument) {
                    throw new Exception('Encryption template has not been initialized');
                }
                $this->encdoc = $reference["encnode"];
                $this->rawNode = $reference["node"];
                $this->type = $reference["type"];
                $encNode = $this->encryptNode($objKey);
                $this->references[$name]["encnode"] = $encNode;
            }
        } finally {
            /* Restore the previous template, node and type however the loop ends. */
            $this->encdoc = $curEncDoc;
            $this->rawNode = $curRawNode;
            $this->type = $curType;
        }
    }

    /**
     * Retrieve the CipherValue text from this encrypted node.
     *
     * @throws Exception
     * @return string|null  The Ciphervalue text, or null if no CipherValue is found.
     */
    public function getCipherValue()
    {
        if (empty($this->rawNode)) {
            throw new Exception('Node to decrypt has not been set');
        }

        $doc = $this->rawNode->ownerDocument;
        if ($doc === null) {
            if ($this->rawNode instanceof DOMDocument) {
                $doc = $this->rawNode;
            } else {
                throw new Exception('Cannot resolve owner document for decryption');
            }
        }
        $xPath = new DOMXPath($doc);
        $xPath->registerNamespace('xmlencr', self::XMLENCNS);
        /* Only handles embedded content right now and not a reference */
        $query = "./xmlencr:CipherData/xmlencr:CipherValue";
        $nodeset = $xPath->query($query, $this->rawNode, false);
        if ($nodeset === false) {
            return null;
        }
        $node = $nodeset->item(0);

        if (!$node) {
                return null;
        }

        /* nodeValue may be null for empty text; invalid base64 becomes empty string in non-strict mode */
        return base64_decode((string) $node->nodeValue);
    }

    /**
     * Decrypt this encrypted node.
     *
     * The behaviour of this function depends on the value of $replace.
     * If $replace is false, we will return the decrypted data as a string.
     * If $replace is true, we will insert the decrypted element(s) into the
     * document, and return the decrypted element(s).
     *
     * With $replace true and $this->type set to Element or Content, the
     * built-in decryption and the library's XML replacement report a failure
     * that depends on the ciphertext with one public exception: Exception
     * with the message XMLSecurityKey::DECRYPTION_FAILURE and no previous
     * exception. This covers a cipher or padding failure in the built-in
     * XMLSecurityKey, decrypted data that is not well-formed XML or does not
     * fit the Type, a DOCTYPE in the decrypted data, and an error while
     * inserting the decrypted nodes. The document is left unchanged when this
     * happens. Undoing a partial replacement uses the DOM methods of the
     * document's node classes, so a registered node class that also refuses
     * those calls (removeChild() of an inserted node, insertBefore() of the
     * EncryptedData node) can leave the document changed. Errors from a
     * missing key, the algorithm policy, the node to decrypt (no node, no
     * parent, no CipherValue), key loading and
     * XMLSecurityKey::DIRECT_RSA15_DECRYPTION_UNSUPPORTED keep their own
     * messages. An exception thrown by a custom decryptData() implementation
     * (a key subclass) propagates unchanged; data it returns goes through the
     * same XML replacement and its failures.
     *
     * With a missing or unknown Type, $replace true returns the decrypted
     * bytes as a string, as $replace false does. Callers that want the bytes
     * should pass $replace false; callers that expect parsed XML should check
     * that the Type is Element or Content first.
     *
     * @param XMLSecurityKey $objKey  The decryption key that should be used when decrypting the node.
     * @param boolean        $replace Whether we should replace the encrypted node in the XML document with the decrypted data. The default is true.
     *
     * @return string|DOMNode|DOMDocument  The decrypted data.
     */
    public function decryptNode(#[\SensitiveParameter] $objKey, $replace=true)
    {
        if (! $objKey instanceof XMLSecurityKey) {
            throw new Exception('Invalid Key');
        }

        if (self::isEncryptedKeyNode($this->rawNode)) {
            KeyTransportAlgorithms::assertAlgorithm($objKey);
        }
        $this->enforceAlgorithmPolicy($objKey);

        $rawNode = $this->rawNode;
        if ($rawNode === null) {
            throw new Exception('Node to decrypt has not been set');
        }

        $encryptedData = $this->getCipherValue();
        if (! $encryptedData) {
            throw new Exception("Cannot locate encrypted data");
        }

        /*
         * Check where the decrypted nodes will go before decrypting, so these
         * errors do not depend on the ciphertext.
         */
        $insertType = null;
        if ($replace && ($this->type === self::Element || $this->type === self::Content)) {
            $insertType = $this->type;
            self::assertReplaceTarget($rawNode, $insertType);
        }

        if ($objKey->getAlgorithm() === XMLSecurityKey::RSA_1_5 && self::isEncryptedKeyNode($rawNode)) {
            /*
             * RSA-1.5 EncryptedKey. The dispatch sets the EncryptedKey
             * context on the key, so this works the same when it runs
             * inside a direct-data dispatch on the same key.
             */
            $decrypted = $objKey->decryptEncryptedKeyData($encryptedData);
        } elseif ($objKey->getAlgorithm() === XMLSecurityKey::RSA_1_5) {
            /*
             * EncryptedData encrypted directly with an RSA-1.5 key. Every
             * input that reaches the built-in direct RSA-1.5 decryption
             * path gets the same capability error
             * (DIRECT_RSA15_DECRYPTION_UNSUPPORTED) before key loading
             * or RSA decryption. getCipherValue() above has already run,
             * so malformed XML or a missing CipherValue can still fail
             * earlier. The call reaches the key's decryptData(), so a
             * provider override can handle the operation itself.
             */
            $decrypted = $objKey->decryptDirectEncryptedData($encryptedData);
        } else {
            $decrypted = $objKey->decryptData($encryptedData);
        }
        if (! is_string($decrypted)) {
            throw new Exception(XMLSecurityKey::DECRYPTION_FAILURE);
        }
        if ($insertType === null) {
            return $decrypted;
        }

        /*
         * Failures while parsing and inserting the decrypted data are all
         * reported the same way, with no previous exception. An insertion or
         * removal that returns false counts as a failure. graft() records
         * each top-level copy before inserting it, so a copy that is only
         * partly built, or that was inserted by a call that then failed, is
         * removed too. A recorded copy that is not under the original parent
         * was not inserted there and is left alone. If removing one copy
         * fails, the remaining copies are still removed and the same
         * exception is raised.
         */
        $inserted = array();
        $parent = $rawNode->parentNode;
        $previous = libxml_use_internal_errors(true);
        try {
            return self::insertDecrypted($rawNode, $insertType, $decrypted, $inserted);
        } catch (\Throwable $e) {
            foreach ($inserted as $node) {
                try {
                    if ($parent !== null && $node->parentNode === $parent) {
                        $parent->removeChild($node);
                    }
                } catch (\Throwable) {
                    /* Keep removing the remaining copies. */
                }
            }
            throw new Exception(XMLSecurityKey::DECRYPTION_FAILURE);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
    }

    /**
     * Check that the decrypted data of $rawNode can be put in place for
     * $type (Element or Content). Called before decryption.
     *
     * @param DOMNode $rawNode
     * @param string $type
     * @return void
     * @throws Exception
     */
    private static function assertReplaceTarget(DOMNode $rawNode, $type)
    {
        if ($type === self::Element && $rawNode->nodeType == XML_DOCUMENT_NODE) {
            return;
        }
        $doc = ($rawNode instanceof DOMDocument) ? $rawNode : $rawNode->ownerDocument;
        if (! $doc instanceof DOMDocument) {
            throw new Exception('Cannot resolve owner document for decryption');
        }
        if ($rawNode->parentNode === null) {
            throw new Exception('Cannot replace node without a parent');
        }
    }

    /**
     * Parse $decrypted and put it in place of $rawNode. Nodes inserted into
     * the document are added to $inserted so the caller can remove them if
     * this throws.
     *
     * @param DOMNode $rawNode
     * @param string $type Element or Content
     * @param string $decrypted
     * @param DOMNode[] $inserted
     * @return DOMNode|DOMDocument
     * @throws Exception
     */
    private static function insertDecrypted(DOMNode $rawNode, $type, $decrypted, array &$inserted)
    {
        $parent = $rawNode->parentNode;
        if ($type === self::Element) {
            if ($rawNode->nodeType == XML_DOCUMENT_NODE) {
                return self::parseDecryptedXML($decrypted);
            }
            $nodes = self::parseDecryptedInContext($decrypted, $parent, true);
            $elements = array_values(array_filter($nodes, function ($n) { return $n instanceof DOMElement; }));
            foreach ($nodes as $n) {
                if ($n instanceof DOMCharacterData && ! $n instanceof DOMComment && trim($n->data) !== '') {
                    throw new Exception('Error parsing decrypted XML');
                }
            }
            if (count($elements) !== 1) {
                throw new Exception('Error parsing decrypted XML');
            }
            $ownerDoc = $rawNode->ownerDocument;
            if (! $ownerDoc instanceof DOMDocument || $parent === null) {
                throw new Exception('Error parsing decrypted XML');
            }
            $importEnc = self::graft($ownerDoc, $elements[0], $parent, $rawNode, $inserted);
            self::removeReplacedNode($parent, $rawNode);
            return $importEnc;
        }
        $doc = ($rawNode instanceof DOMDocument) ? $rawNode : $rawNode->ownerDocument;
        if (! $doc instanceof DOMDocument || $parent === null) {
            throw new Exception('Error parsing decrypted XML');
        }
        foreach (self::parseDecryptedInContext($decrypted, $parent) as $child) {
            self::graft($doc, $child, $parent, $rawNode, $inserted);
        }
        self::removeReplacedNode($parent, $rawNode);
        return $parent;
    }

    /**
     * Remove $rawNode from $parent once its decrypted nodes are in place.
     * A removeChild() that returns false or throws is treated as a failure,
     * so the caller removes the inserted nodes and the document is left
     * unchanged. If $rawNode was detached anyway, it is put back at its
     * position first.
     *
     * @param DOMNode $parent
     * @param DOMNode $rawNode
     * @return void
     * @throws Exception
     */
    private static function removeReplacedNode(DOMNode $parent, DOMNode $rawNode)
    {
        $next = $rawNode->nextSibling;
        try {
            $removed = $parent->removeChild($rawNode);
        } catch (\Throwable $e) {
            self::restoreNode($parent, $rawNode, $next);
            throw $e;
        }
        if ($removed === false) {
            self::restoreNode($parent, $rawNode, $next);
            throw new Exception('Error inserting decrypted XML');
        }
    }

    /**
     * Put $node back under $parent in front of $next if a failed removal
     * detached it.
     *
     * @param DOMNode $parent
     * @param DOMNode $node
     * @param DOMNode|null $next
     * @return void
     */
    private static function restoreNode(DOMNode $parent, DOMNode $node, $next)
    {
        if ($node->parentNode !== $parent) {
            $parent->insertBefore($node, $next);
        }
    }

    /**
     * In-scope namespace bindings (prefix => URI, '' for the default namespace)
     * for a node, excluding the implicit xml prefix.
     *
     * @param DOMNode|null $node
     * @return array<string, string>
     */
    private static function inScopeNamespaces($node)
    {
        $map = array();
        if (! $node instanceof DOMElement) {
            return $map;
        }
        $xp = new DOMXPath($node->ownerDocument);
        $list = $xp->query('namespace::*', $node);
        if ($list === false) {
            return $map;
        }
        foreach ($list as $ns) {
            if ($ns->nodeName === 'xmlns:xml') {
                continue;
            }
            $prefix = ($ns->nodeName === 'xmlns') ? '' : substr($ns->nodeName, 6);
            $map[$prefix] = $ns->nodeValue;
        }
        return $map;
    }

    /**
     * Serialize $node (element: $declare => add in-scope declarations on it).
     * Always emits xmlns="" when a no-namespace element sits under a default namespace.
     *
     * @param DOMDocument $doc
     * @param DOMNode $node
     * @param bool $declare
     * @return string|false
     */
    private static function serializeInContext(DOMDocument $doc, DOMNode $node, $declare)
    {
        if ($node instanceof DOMDocument) {
            /* A whole document: no ancestors to declare, but descendants still
             * need the same xmlns="" handling as an element subtree. */
            $root = $node->documentElement;
            if ($root === null) {
                return $doc->saveXML($node);
            }
            $marked = self::markMissingEmptyDefaults($root);
            try {
                return $doc->saveXML($node);
            } finally {
                foreach ($marked as $markedElement) {
                    $markedElement->removeAttribute('xmlns');
                }
            }
        }
        if (! $node instanceof DOMElement) {
            return $doc->saveXML($node);
        }
        /* saveXML omits xmlns="" on a no-namespace element created through the DOM
         * under a default namespace. Declare it on those descendants before
         * serializing, then remove it so the caller's tree is unchanged.
         * The serialized node itself is handled below, with the same rules. */
        $marked = self::markMissingEmptyDefaults($node);
        try {
            $xml = $doc->saveXML($node);
        } finally {
            foreach ($marked as $markedElement) {
                $markedElement->removeAttribute('xmlns');
            }
        }
        if ($xml === false) {
            return $xml;
        }
        $inScope = self::inScopeNamespaces($node->parentNode);
        $own = self::startTagDeclaredPrefixes($xml);
        $add = '';
        foreach ($inScope as $prefix => $uri) {
            if (isset($own[$prefix])) {
                continue;   // the element declares this prefix itself
            }
            if ($prefix === '') {
                if ($node->namespaceURI === null) {
                    // XMLENC 4.5.3.1: keep a no-namespace element out of the context's default namespace
                    $add .= ' xmlns=""';
                    continue;
                }
                if (! $declare) {
                    continue;
                }
            } elseif (! $declare) {
                continue;
            }
            $add .= ' ' . ($prefix === '' ? 'xmlns' : 'xmlns:' . $prefix) . '="'
                . htmlspecialchars($uri, ENT_QUOTES | ENT_XML1, 'UTF-8') . '"';
        }
        if ($add === '') {
            return $xml;
        }
        $len = strlen('<' . $node->nodeName);
        return substr($xml, 0, $len) . $add . substr($xml, $len);
    }

    /**
     * Prefixes declared by attributes on the start tag of $xml ('' for the default).
     * Attribute values are skipped, so text such as xmlns:p= inside a value is not
     * treated as a declaration.
     *
     * @param string $xml
     * @return array<string, bool>
     */
    private static function startTagDeclaredPrefixes($xml)
    {
        $own = array();
        $len = strlen($xml);
        if ($len < 2 || $xml[0] !== '<') {
            return $own;
        }
        $i = 1;
        while ($i < $len) {
            $c = $xml[$i];
            if ($c === ' ' || $c === "\t" || $c === "\n" || $c === "\r" || $c === '/' || $c === '>') {
                break;
            }
            $i++;
        }
        while ($i < $len) {
            while ($i < $len && ($xml[$i] === ' ' || $xml[$i] === "\t" || $xml[$i] === "\n" || $xml[$i] === "\r")) {
                $i++;
            }
            if ($i >= $len || $xml[$i] === '>' || $xml[$i] === '/') {
                break;
            }
            $nameStart = $i;
            while ($i < $len) {
                $c = $xml[$i];
                if ($c === '=' || $c === ' ' || $c === "\t" || $c === "\n" || $c === "\r" || $c === '>' || $c === '/') {
                    break;
                }
                $i++;
            }
            $attr = substr($xml, $nameStart, $i - $nameStart);
            while ($i < $len && ($xml[$i] === ' ' || $xml[$i] === "\t" || $xml[$i] === "\n" || $xml[$i] === "\r")) {
                $i++;
            }
            if ($i < $len && $xml[$i] === '=') {
                $i++;
                while ($i < $len && ($xml[$i] === ' ' || $xml[$i] === "\t" || $xml[$i] === "\n" || $xml[$i] === "\r")) {
                    $i++;
                }
                if ($i < $len && ($xml[$i] === '"' || $xml[$i] === "'")) {
                    $q = $xml[$i];
                    $i++;
                    while ($i < $len && $xml[$i] !== $q) {
                        $i++;
                    }
                    if ($i < $len) {
                        $i++;
                    }
                }
            }
            if ($attr === 'xmlns') {
                $own[''] = true;
            } elseif (strlen($attr) > 6 && strncmp($attr, 'xmlns:', 6) === 0) {
                $own[substr($attr, 6)] = true;
            }
        }
        return $own;
    }

    /**
     * Set xmlns="" on descendant elements that are in no namespace while a
     * non-empty default namespace is in scope, and that do not declare one.
     * The serialized element itself is left alone. Returns the elements changed.
     *
     * @param DOMElement $node
     * @return DOMElement[]
     */
    private static function markMissingEmptyDefaults(DOMElement $node)
    {
        $marked = array();
        $suppress = false;
        if ($node->hasAttribute('xmlns') && $node->getAttribute('xmlns') === '') {
            $suppress = true;
        } elseif ($node->namespaceURI === null && ! $node->hasAttribute('xmlns')) {
            $scope = self::inScopeNamespaces($node->parentNode);
            if (isset($scope['']) && $scope[''] !== '') {
                $suppress = true;
            }
        }
        foreach (iterator_to_array($node->childNodes) as $child) {
            if ($child instanceof DOMElement) {
                self::markEmptyDefault($child, $suppress, $marked);
            }
        }
        return $marked;
    }

    /**
     * @param DOMElement $el
     * @param bool $parentSuppressesDefault true when an ancestor xmlns="" already covers $el
     * @param DOMElement[] $marked
     */
    private static function markEmptyDefault(DOMElement $el, $parentSuppressesDefault, array &$marked)
    {
        $suppress = false;
        if ($el->hasAttribute('xmlns') && $el->getAttribute('xmlns') === '') {
            $suppress = true;
        } elseif ($el->namespaceURI === null && ! $el->hasAttribute('xmlns')) {
            if ($parentSuppressesDefault) {
                $suppress = true;
            } else {
                $scope = self::inScopeNamespaces($el);
                if (isset($scope['']) && $scope[''] !== '') {
                    $el->setAttribute('xmlns', '');
                    $marked[] = $el;
                    $suppress = true;
                }
            }
        }
        foreach (iterator_to_array($el->childNodes) as $child) {
            if ($child instanceof DOMElement) {
                self::markEmptyDefault($child, $suppress, $marked);
            }
        }
    }

    /**
     * Copy $src (and descendants) into $doc as a child of $parent, in front of $before,
     * one node at a time. Inserting a whole imported subtree lets PHP's namespace
     * reconciliation hoist an attribute's declaration from its element onto the subtree
     * root, which changes inclusive C14N output; per-node insertion keeps declarations
     * exactly where they were parsed.
     *
     * @param DOMDocument $doc
     * @param DOMNode $src
     * @param DOMNode $parent
     * @param DOMNode|null $before
     * @param DOMNode[]|null $inserted receives the copy to be inserted under $parent
     * @return DOMNode
     * @throws Exception when insertBefore() or appendChild() returns false
     */
    private static function graft(DOMDocument $doc, DOMNode $src, DOMNode $parent, $before = null, ?array &$inserted = null)
    {
        $copy = $doc->importNode($src, false);
        /*
         * Record the copy before inserting it, so a copy that ends up in the
         * document is removed on failure even if the insertion call returns
         * false or throws.
         */
        if ($inserted !== null) {
            $inserted[] = $copy;
        }
        if ($before !== null) {
            $result = $parent->insertBefore($copy, $before);
        } else {
            $result = $parent->appendChild($copy);
        }
        if ($result === false) {
            throw new Exception('Error inserting decrypted XML');
        }
        foreach ($src->childNodes as $child) {
            self::graft($doc, $child, $copy);
        }
        return $copy;
    }

    /**
     * Whether decrypted Element octets carry their own encoding information
     * (XML 1.0 Appendix F): a UTF-8, UTF-16LE or UTF-16BE byte order mark,
     * an XML declaration in UTF-8 or another ASCII-compatible encoding, or
     * an XML declaration in UTF-16 without a byte order mark. Such octets
     * are parsed on their own before they are placed in the parent's
     * namespace context.
     *
     * @param string $xml
     * @return bool
     */
    private static function isStandaloneXML($xml)
    {
        foreach (array("\xEF\xBB\xBF", "\xFF\xFE", "\xFE\xFF", "<\x00?\x00", "\x00<\x00?") as $signature) {
            if (strncmp($xml, $signature, strlen($signature)) === 0) {
                return true;
            }
        }
        return preg_match('/^<\?xml\s/', $xml) === 1;
    }

    /**
     * Serialize the document element of a parsed standalone payload as UTF-8,
     * without an XML declaration. The element is serialized from its own
     * document, so its namespace declarations stay where they were written.
     *
     * @param DOMDocument $doc
     * @return string
     * @throws Exception
     */
    private static function serializeElementUTF8(DOMDocument $doc)
    {
        $root = $doc->documentElement;
        if ($root === null) {
            throw new Exception('Error parsing decrypted XML');
        }
        $xml = $doc->saveXML($root);
        if (! is_string($xml)) {
            throw new Exception('Error parsing decrypted XML');
        }
        return $xml;
    }

    /**
     * Parse decrypted octets in the namespace context of $context (XMLENC 4.5.1).
     *
     * @param string $xml
     * @param DOMNode|null $context
     * @param bool $elementMode
     * @return DOMNode[] the parsed top-level nodes
     */
    private static function parseDecryptedInContext($xml, $context, $elementMode = false)
    {
        if ($elementMode && self::isStandaloneXML($xml)) {
            /* A declaration or a byte order mark cannot sit inside the wrapper. Parse the
             * payload once on its own (this honours its encoding and rejects a DOCTYPE, as
             * before) and carry on with the UTF-8 serialization of its document element. */
            $standalone = self::parseDecryptedXML($xml);
            $xml = self::serializeElementUTF8($standalone);
        }
        $decl = '';
        foreach (self::inScopeNamespaces($context) as $prefix => $uri) {
            $decl .= ' ' . ($prefix === '' ? 'xmlns' : 'xmlns:' . $prefix) . '="'
                . htmlspecialchars($uri, ENT_QUOTES | ENT_XML1, 'UTF-8') . '"';
        }
        /* A DOCTYPE is not well-formed inside the wrapper, so it fails to parse here. */
        $tmp = self::parseDecryptedXML('<xmlenc-ctx' . $decl . '>' . $xml . '</xmlenc-ctx>');
        return iterator_to_array($tmp->documentElement->childNodes, false);
    }

    /**
     * Safely parse decrypted XML.
     *
     * External entity resolution is disabled (LIBXML_NONET and the parser
     * default of not expanding entities), and any DOCTYPE is rejected. XML
     * Encryption payloads never legitimately carry a DOCTYPE, so refusing one
     * closes off entity-expansion (billion laughs) and XXE vectors in content
     * that an attacker who knows the key could otherwise craft.
     *
     * @param string $xml
     * @return DOMDocument
     * @throws Exception
     */
    private static function parseDecryptedXML($xml)
    {
        $doc = new DOMDocument();
        $previous = libxml_use_internal_errors(true);
        $loaded = $doc->loadXML($xml, LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        if ($loaded === false || $doc->documentElement === null) {
            throw new Exception('Error parsing decrypted XML');
        }
        if ($doc->doctype !== null) {
            throw new Exception('Decrypted XML must not contain a DOCTYPE');
        }
        return $doc;
    }

    /**
     * Encrypt the XMLSecurityKey
     *
     * @param XMLSecurityKey $srcKey
     * @param XMLSecurityKey $rawKey
     * @param bool $append
     * @return void
     * @throws Exception
     */
    public function encryptKey(#[\SensitiveParameter] $srcKey, #[\SensitiveParameter] $rawKey, $append=true)
    {
        if ((! $srcKey instanceof XMLSecurityKey) || (! $rawKey instanceof XMLSecurityKey)) {
            throw new Exception('Invalid Key');
        }
        KeyTransportAlgorithms::assertAlgorithm($srcKey);
        if ($this->encdoc === null) {
            throw new Exception('Encryption template has not been initialized');
        }
        if (! is_string($rawKey->key)) {
            throw new Exception('Key is missing data to perform the encryption');
        }
        /*
         * Wrap the bytes the data cipher uses. A symmetric key longer than its
         * algorithm size is truncated at use, so the receiver must be given
         * that same prefix.
         */
        $keyBytes = $rawKey->key;
        $keySize = $rawKey->isSymmetricCipher() ? $rawKey->getSymmetricKeySize() : null;
        if ($keySize !== null && strlen($keyBytes) > $keySize) {
            $keyBytes = substr($keyBytes, 0, $keySize);
        }
        $encryptedKey = $srcKey->encryptData($keyBytes);
        if (! is_string($encryptedKey)) {
            throw new Exception('Failure encrypting Data');
        }
        $strEncKey = base64_encode($encryptedKey);
        $root = $this->encdoc->documentElement;
        if ($root === null) {
            throw new Exception('Error locating EncryptedData element within template');
        }
        $encKey = $this->encdoc->createElementNS(self::XMLENCNS, 'xenc:EncryptedKey');
        if ($encKey === false) {
            throw new Exception('Error creating EncryptedKey element');
        }
        if ($append) {
            $keyInfo = $this->encdoc->createElementNS('http://www.w3.org/2000/09/xmldsig#', 'dsig:KeyInfo');
            if ($keyInfo === false) {
                throw new Exception('Error creating KeyInfo element');
            }
            $root->insertBefore($keyInfo, $root->firstChild);
            $keyInfo->appendChild($encKey);
        } else {
            $this->encKey = $encKey;
        }
        $encMethod = $this->encdoc->createElementNS(self::XMLENCNS, 'xenc:EncryptionMethod');
        if ($encMethod === false) {
            throw new Exception('Error creating EncryptionMethod element');
        }
        $encMethod->setAttribute('Algorithm', $srcKey->getAlgorithm());
        $this->appendOAEPParameters($encMethod, $srcKey);
        $encKey->appendChild($encMethod);
        if (! empty($srcKey->name)) {
            $keyInfo = $this->encdoc->createElementNS('http://www.w3.org/2000/09/xmldsig#', 'dsig:KeyInfo');
            if ($keyInfo === false) {
                throw new Exception('Error creating KeyInfo element');
            }
            $encKey->appendChild($keyInfo);
            $keyInfo->appendChild($this->encdoc->createElementNS('http://www.w3.org/2000/09/xmldsig#', 'dsig:KeyName', $srcKey->name));
        }
        $cipherData = $this->encdoc->createElementNS(self::XMLENCNS, 'xenc:CipherData');
        if ($cipherData === false) {
            throw new Exception('Error creating CipherData element');
        }
        $encKey->appendChild($cipherData);
        $cipherData->appendChild($this->encdoc->createElementNS(self::XMLENCNS, 'xenc:CipherValue', $strEncKey));
        if (count($this->references) > 0) {
            $refList = $this->encdoc->createElementNS(self::XMLENCNS, 'xenc:ReferenceList');
            if ($refList === false) {
                throw new Exception('Error creating ReferenceList element');
            }
            $encKey->appendChild($refList);
            foreach ($this->references AS $name => $reference) {
                $refuri = $reference["refuri"];
                $dataRef = $this->encdoc->createElementNS(self::XMLENCNS, 'xenc:DataReference');
                if ($dataRef === false) {
                    throw new Exception('Error creating DataReference element');
                }
                $dataRef->setAttribute("URI", '#' . $refuri);
                $refList->appendChild($dataRef);
            }
        }
        return;
    }

    /**
     * @param XMLSecurityKey $encKey
     * @return string
     * @throws Exception
     */
    public function decryptKey(#[\SensitiveParameter] $encKey)
    {
        if (! $encKey->isEncrypted) {
            throw new Exception("Key is not Encrypted");
        }
        KeyTransportAlgorithms::assertAlgorithm($encKey);
        if (empty($encKey->key)) {
            throw new Exception("Key is missing data to perform the decryption");
        }
        $decrypted = $this->decryptNode($encKey, false);
        if (! is_string($decrypted)) {
            throw new Exception('Failure decrypting Data');
        }
        return $decrypted;
    }

    /**
     * @param DOMNode $element
     * @return DOMNode|null
     */
    public function locateEncryptedData($element)
    {
        if ($element instanceof DOMDocument) {
            $doc = $element;
        } else {
            $doc = $element->ownerDocument;
        }
        if ($doc) {
            $xpath = new DOMXPath($doc);
            $query = "//*[local-name()='EncryptedData' and namespace-uri()='".self::XMLENCNS."']";
            $nodeset = $xpath->query($query);
            if ($nodeset === false) {
                return null;
            }
            return $nodeset->item(0);
        }
        return null;
    }

    /**
     * Returns the key from the DOM
     * @param null|DOMNode $node
     * @return null|XMLSecurityKey
     */
    public function locateKey($node=null)
    {
        if (empty($node)) {
            $node = $this->rawNode;
        }
        if (! $node instanceof DOMNode) {
            return null;
        }
        if ($doc = $node->ownerDocument) {
            $xpath = new DOMXPath($doc);
            $xpath->registerNamespace('xmlsecenc', self::XMLENCNS);
            $query = "./xmlsecenc:EncryptionMethod";
            $nodeset = $xpath->query($query, $node, false);
            if ($nodeset === false) {
                return null;
            }
            if ($nodeset->length > 1) {
                throw new Exception('Multiple EncryptionMethod elements');
            }
            if ($encmeth = $nodeset->item(0)) {
                if (! $encmeth instanceof DOMElement) {
                    return null;
                }
                $attrAlgorithm = $encmeth->getAttribute("Algorithm");
                try {
                    $objKey = new XMLSecurityKey($attrAlgorithm, array('type' => 'private'));
                } catch (Exception $e) {
                    return null;
                }
                if (self::isEncryptedKeyNode($node)) {
                    KeyTransportAlgorithms::assertAlgorithm($objKey);
                }
                $this->enforceAlgorithmPolicy($objKey);
                if ($objKey->getOAEPParameters() !== null) {
                    $this->readOAEPParameters($encmeth, $objKey);
                }
                return $objKey;
            }
        }
        return null;
    }

    private function readOAEPParameters(DOMElement $encMethod, #[\SensitiveParameter] XMLSecurityKey $key): void
    {
        $digest = XMLSecurityDSig::SHA1;
        $mgf = self::XMLENC11NS.'mgf1sha1';
        $label = '';
        $namespaces = array(
            'DigestMethod' => XMLSecurityDSig::XMLDSIGNS,
            'MGF' => self::XMLENC11NS,
            'OAEPparams' => self::XMLENCNS,
        );
        $seen = array();
        foreach ($encMethod->childNodes as $parameter) {
            if (! $parameter instanceof DOMElement) {
                if (($parameter->nodeType === XML_TEXT_NODE || $parameter->nodeType === XML_CDATA_SECTION_NODE)
                    && trim($parameter->textContent) !== '') {
                    throw new Exception('Invalid RSA-OAEP parameter content');
                }
                continue;
            }
            $name = $parameter->localName;
            if ($name === 'KeySize' && $parameter->namespaceURI === self::XMLENCNS) {
                /* xenc:KeySize is the RSA modulus size in bits. Accept an
                   xs:integer form of 1-999999 (optional +, any leading zeros)
                   after trim, and keep the normalized integer. */
                if (isset($seen[$name])) {
                    throw new Exception('Duplicate RSA-OAEP parameter: '.$name);
                }
                $seen[$name] = true;
                $lexical = trim($parameter->textContent);
                if ($parameter->firstElementChild !== null
                    || preg_match('/^\+?0*[1-9][0-9]{0,5}$/', $lexical) !== 1) {
                    throw new Exception('Invalid RSA-OAEP parameter content');
                }
                $key->setOAEPKeySize((int) ltrim($lexical, '+0'));
                continue;
            }
            if (! isset($namespaces[$name]) || $parameter->namespaceURI !== $namespaces[$name]) {
                throw new Exception('Unsupported RSA-OAEP parameter element');
            }
            if (isset($seen[$name])) {
                throw new Exception('Duplicate RSA-OAEP parameter: '.$name);
            }
            $seen[$name] = true;
            foreach ($parameter->childNodes as $child) {
                if ($child instanceof DOMElement) {
                    throw new Exception('Invalid RSA-OAEP parameter content');
                }
            }
            if ($name === 'OAEPparams') {
                $encoded = str_replace(array(' ', "\t", "\r", "\n"), '', $parameter->textContent);
                $label = base64_decode($encoded, true);
                if ($label === false || base64_encode($label) !== $encoded) {
                    throw new Exception('Invalid RSA-OAEP label encoding');
                }
            } else {
                if (trim($parameter->textContent) !== '') {
                    throw new Exception('Invalid RSA-OAEP parameter content');
                }
                if ($name === 'DigestMethod') {
                    $digest = $parameter->getAttribute('Algorithm');
                } else {
                    if ($key->getAlgorithm() === XMLSecurityKey::RSA_OAEP_MGF1P) {
                        throw new Exception('rsa-oaep-mgf1p prohibits an MGF element');
                    }
                    $mgf = $parameter->getAttribute('Algorithm');
                }
            }
        }
        $key->setOAEPParameters($digest, $mgf, $label);
    }

    private function appendOAEPParameters(DOMElement $encMethod, #[\SensitiveParameter] XMLSecurityKey $key): void
    {
        $params = $key->getOAEPParameters();
        if ($params === null) {
            return;
        }
        $doc = $encMethod->ownerDocument;
        if ($doc === null) {
            throw new Exception('Cannot resolve owner document for encryption');
        }
        if ($params['label'] !== '') {
            $label = $doc->createElementNS(
                self::XMLENCNS, 'xenc:OAEPparams', base64_encode($params['label'])
            );
            if ($label === false) {
                throw new Exception('Error creating OAEPparams element');
            }
            $encMethod->appendChild($label);
        }
        $digest = $doc->createElementNS(XMLSecurityDSig::XMLDSIGNS, 'dsig:DigestMethod');
        if ($digest === false) {
            throw new Exception('Error creating DigestMethod element');
        }
        $digest->setAttribute('Algorithm', $params['digest']);
        $encMethod->appendChild($digest);
        if ($key->getAlgorithm() === XMLSecurityKey::RSA_OAEP) {
            $mgf = $doc->createElementNS(self::XMLENC11NS, 'xenc11:MGF');
            if ($mgf === false) {
                throw new Exception('Error creating MGF element');
            }
            $mgf->setAttribute('Algorithm', $params['mgf']);
            $encMethod->appendChild($mgf);
        }
    }

    /**
     * Direct RSA-1.5 encryption of an EncryptedData (no EncryptedKey) requires
     * $allowRSA15KeyTransport. Called before encryptNode() or
     * encryptReferences() changes a template or the caller's document.
     *
     * @param XMLSecurityKey $objKey
     * @return void
     * @throws Exception
     */
    private function assertDirectEncryptionAllowed(#[\SensitiveParameter] XMLSecurityKey $objKey)
    {
        if ($objKey->getAlgorithm() === XMLSecurityKey::RSA_1_5 && ! $this->allowRSA15KeyTransport) {
            throw new Exception(
                self::DIRECT_RSA15_ENCRYPTION_DISABLED
                . '; set allowRSA15KeyTransport = true to opt in for a peer that requires it.'
                . ' The built-in key implementation cannot decrypt the result'
            );
        }
    }

    /**
     * @param mixed $node
     * @return bool
     */
    private static function isEncryptedKeyNode($node)
    {
        return $node instanceof DOMElement
            && $node->localName === 'EncryptedKey'
            && $node->namespaceURI === self::XMLENCNS;
    }

    /**
     * Enforce the configured algorithm policy for a key located in the document.
     *
     * Fails closed (throws) when the document-selected algorithm is not
     * permitted. This is what prevents an attacker from downgrading key
     * transport to RSA-1.5 or selecting an algorithm outside a caller's
     * allowlist.
     *
     * @param XMLSecurityKey $objKey
     * @return void
     * @throws Exception
     */
    private function enforceAlgorithmPolicy(#[\SensitiveParameter] $objKey)
    {
        if (! $objKey instanceof XMLSecurityKey) {
            return;
        }
        $algorithm = $objKey->getAlgorithm();
        if (! is_string($algorithm)) {
            throw new Exception('Invalid key algorithm');
        }
        if ($objKey->isSymmetricCipher()) {
            if (! in_array($algorithm, $this->allowedDataAlgorithms, true)) {
                throw new Exception("Data encryption algorithm is not allowed: '$algorithm'");
            }
            return;
        }
        /* Asymmetric key-transport algorithm. */
        if ($algorithm === XMLSecurityKey::RSA_1_5 && ! $this->allowRSA15KeyTransport) {
            throw new Exception(
                'RSA-1.5 key transport is disabled (Bleichenbacher risk); '
                . 'set allowRSA15KeyTransport = true to opt in'
            );
        }
        if (! in_array($algorithm, $this->allowedKeyAlgorithms, true)) {
            if ($algorithm === XMLSecurityKey::RSA_1_5) {
                throw new Exception(
                    "Key transport algorithm is not allowed: '$algorithm'; "
                    . 'add XMLSecurityKey::RSA_1_5 to allowedKeyAlgorithms (property or static argument) to opt in'
                );
            }
            throw new Exception("Key transport algorithm is not allowed: '$algorithm'");
        }
    }

    /**
     * Give an EncryptedKey key the key size of the data algorithm it unwraps
     * a key for. Built-in RSA-1.5 decryption uses it (see
     * XMLSecurityKey::setExpectedSessionKeySize()).
     *
     * The size comes from the base key when it is a symmetric data key. When
     * no base key was given and the lookup started at an EncryptedData, it
     * comes from that EncryptedData's EncryptionMethod, provided the
     * algorithm is a symmetric cipher on $allowedDataAlgorithms. Otherwise no
     * size is set.
     *
     * Only an RSA-1.5 EncryptedKey key uses the size, so for any other key
     * transport algorithm (RSA-OAEP) the key is returned unchanged and no
     * size is derived or checked.
     *
     * @param null|XMLSecurityKey $dataKey
     * @param XMLSecurityKey $encryptedKey
     * @param DOMNode $node The node the lookup started at.
     * @param array<int, string> $allowedDataAlgorithms
     * @return XMLSecurityKey
     * @throws Exception
     */
    private static function withExpectedSessionKeySize(#[\SensitiveParameter] $dataKey, #[\SensitiveParameter] XMLSecurityKey $encryptedKey, DOMNode $node, array $allowedDataAlgorithms)
    {
        if ($encryptedKey->getAlgorithm() !== XMLSecurityKey::RSA_1_5) {
            return $encryptedKey;
        }
        $size = null;
        if ($dataKey instanceof XMLSecurityKey) {
            if ($dataKey->isSymmetricCipher()) {
                $size = $dataKey->getSymmetricKeySize();
            }
        } else {
            $size = self::encryptedDataKeySize($node, $allowedDataAlgorithms);
        }
        if ($size !== null) {
            $encryptedKey->setExpectedSessionKeySize($size);
        }
        return $encryptedKey;
    }

    /**
     * Key size in bytes of the symmetric data algorithm named by the single
     * direct EncryptionMethod of an EncryptedData, or null when $node is not
     * an EncryptedData, has no single EncryptionMethod, or names an
     * algorithm that is not on $allowedDataAlgorithms or is not a symmetric
     * cipher. A key object is created only for an allowed algorithm.
     *
     * @param DOMNode $node
     * @param array<int, string> $allowedDataAlgorithms
     * @return int|null
     */
    private static function encryptedDataKeySize(DOMNode $node, array $allowedDataAlgorithms)
    {
        if (! $node instanceof DOMElement
            || $node->localName !== 'EncryptedData'
            || $node->namespaceURI !== self::XMLENCNS) {
            return null;
        }
        $method = null;
        foreach ($node->childNodes as $child) {
            if ($child instanceof DOMElement
                && $child->localName === 'EncryptionMethod'
                && $child->namespaceURI === self::XMLENCNS) {
                if ($method !== null) {
                    return null;
                }
                $method = $child;
            }
        }
        if ($method === null) {
            return null;
        }
        $algorithm = $method->getAttribute('Algorithm');
        if (! in_array($algorithm, $allowedDataAlgorithms, true)) {
            return null;
        }
        try {
            $key = new XMLSecurityKey($algorithm);
        } catch (Exception $e) {
            return null;
        }
        return $key->isSymmetricCipher() ? $key->getSymmetricKeySize() : null;
    }

    /**
     * @param null|XMLSecurityKey $objBaseKey
     * @param null|DOMNode $node
     * @param int $depth
     * @param bool $allowRSA15
     * @param array<int, string> $allowedKeyAlgorithms Key-transport allowlist applied to any resolved EncryptedKey
     *                                                 (defaults to DEFAULT_KEY_ALGORITHMS; null is a TypeError)
     * @param array<int, string> $allowedDataAlgorithms Copied onto the inner XMLSecEnc context
     *                                                 (defaults to DEFAULT_DATA_ALGORITHMS).
     *                                                     It does not affect decryption. Symmetric data encryption
     *                                                     is governed by the EncryptedData reader's allowedDataAlgorithms.
     * @return null|XMLSecurityKey
     * @throws Exception
     */
    public static function staticLocateKeyInfo(
        #[\SensitiveParameter] $objBaseKey=null,
        $node=null,
        $depth=0,
        $allowRSA15=false,
        array $allowedKeyAlgorithms=self::DEFAULT_KEY_ALGORITHMS,
        array $allowedDataAlgorithms=self::DEFAULT_DATA_ALGORITHMS
    ) {
        if (empty($node) || (! $node instanceof DOMNode)) {
            return null;
        }
        /*
         * Bound the EncryptedKey / RetrievalMethod resolution chain. A crafted
         * document can otherwise reference EncryptedKey elements in a cycle
         * (e.g. a RetrievalMethod pointing back at its own EncryptedKey),
         * causing unbounded recursion and memory exhaustion (DoS).
         */
        if ($depth > self::MAX_KEYINFO_DEPTH) {
            throw new Exception('EncryptedKey reference chain is too deep');
        }
        $doc = $node->ownerDocument;
        if (!$doc) {
            return null;
        }

        $xpath = new DOMXPath($doc);
        $xpath->registerNamespace('xmlsecenc', self::XMLENCNS);
        $xpath->registerNamespace('xmlsecdsig', XMLSecurityDSig::XMLDSIGNS);
        $query = "./xmlsecdsig:KeyInfo";
        $nodeset = $xpath->query($query, $node, false);
        if ($nodeset === false) {
            return $objBaseKey;
        }
        $encmeth = $nodeset->item(0);
        if (!$encmeth) {
            /* No KeyInfo in EncryptedData / EncryptedKey. */
            return $objBaseKey;
        }

        foreach ($encmeth->childNodes AS $child) {
            if (! $child instanceof DOMElement) {
                continue;
            }
            switch ($child->localName) {
                case 'KeyName':
                    if (! empty($objBaseKey)) {
                        $objBaseKey->name = $child->nodeValue;
                    }
                    break;
                case 'KeyValue':
                    foreach ($child->childNodes AS $keyval) {
                        if (! $keyval instanceof DOMElement) {
                            continue;
                        }
                        switch ($keyval->localName) {
                            case 'DSAKeyValue':
                                throw new Exception("DSAKeyValue currently not supported");
                            case 'RSAKeyValue':
                                $modulus = null;
                                $exponent = null;
                                if ($modulusNode = $keyval->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Modulus')->item(0)) {
                                    $modulus = base64_decode((string) $modulusNode->nodeValue);
                                }
                                if ($exponentNode = $keyval->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Exponent')->item(0)) {
                                    $exponent = base64_decode((string) $exponentNode->nodeValue);
                                }
                                if (empty($modulus) || empty($exponent)) {
                                    throw new Exception("Missing Modulus or Exponent");
                                }
                                if ($objBaseKey === null) {
                                    throw new Exception('Cannot load KeyValue without a base key');
                                }
                                $publicKey = XMLSecurityKey::convertRSA($modulus, $exponent);
                                $objBaseKey->loadKey($publicKey);
                                break;
                            case 'ECKeyValue':
                                $namedCurveNode = $keyval->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIG11NS, 'NamedCurve')->item(0);
                                $publicKeyNode = $keyval->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIG11NS, 'PublicKey')->item(0);
                                if (! $namedCurveNode instanceof DOMElement || ! $publicKeyNode) {
                                    /* ECParameters (explicit curve parameters) are not supported. */
                                    throw new Exception("Missing NamedCurve or PublicKey");
                                }
                                $curveURI = $namedCurveNode->getAttribute('URI');
                                if (strncmp($curveURI, 'urn:oid:', 8) !== 0) {
                                    throw new Exception("Unsupported NamedCurve URI");
                                }
                                $point = base64_decode(preg_replace('/\s+/', '', (string) $publicKeyNode->textContent), true);
                                if (empty($point)) {
                                    throw new Exception("Invalid ECKeyValue PublicKey");
                                }
                                if ($objBaseKey === null) {
                                    throw new Exception('Cannot load KeyValue without a base key');
                                }
                                $publicKey = XMLSecurityKey::convertEC(substr($curveURI, 8), $point, $objBaseKey->allowedECCurves);
                                $objBaseKey->loadKey($publicKey);
                                break;
                        }
                    }
                    break;
                case 'RetrievalMethod':
                    $type = $child->getAttribute('Type');
                    if ($type !== 'http://www.w3.org/2001/04/xmlenc#EncryptedKey') {
                        /* Unsupported key type. */
                        break;
                    }
                    $uri = $child->getAttribute('URI');
                    if ($uri === '' || $uri[0] !== '#') {
                        /* URI not a reference - unsupported. */
                        break;
                    }
                    $id = substr($uri, 1);

                    /*
                     * Compare the URI fragment to each xenc:EncryptedKey Id
                     * in PHP so the match is exact and does not depend on
                     * how the value would be written into an XPath literal.
                     * Count before touching any candidate, so the result
                     * does not depend on document order and no candidate
                     * is processed when the reference is ambiguous.
                     */
                    $matches = array();
                    foreach ($doc->getElementsByTagNameNS(self::XMLENCNS, 'EncryptedKey') as $keyNode) {
                        if ($keyNode->hasAttribute('Id') && $keyNode->getAttribute('Id') === $id) {
                            $matches[] = $keyNode;
                        }
                    }
                    if (count($matches) === 0) {
                        throw new Exception("Unable to locate EncryptedKey with @Id='$id'.");
                    }
                    if (count($matches) > 1) {
                        throw new Exception("Multiple EncryptedKey elements with @Id='$id'.");
                    }

                    return self::withExpectedSessionKeySize($objBaseKey, XMLSecurityKey::fromEncryptedKeyElement(
                        $matches[0], $depth + 1, $allowRSA15, $allowedKeyAlgorithms, $allowedDataAlgorithms
                    ), $node, $allowedDataAlgorithms);
                case 'EncryptedKey':
                    if ($child->namespaceURI !== self::XMLENCNS) {
                        break;
                    }
                    return self::withExpectedSessionKeySize($objBaseKey, XMLSecurityKey::fromEncryptedKeyElement(
                        $child, $depth + 1, $allowRSA15, $allowedKeyAlgorithms, $allowedDataAlgorithms
                    ), $node, $allowedDataAlgorithms);
                case 'X509Data':
                    $x509certNodes = $child->getElementsByTagName('X509Certificate');
                    if ($x509certNodes->length > 0) {
                        $x509certNode = $x509certNodes->item(0);
                        if ($x509certNode === null) {
                            break;
                        }
                        $x509cert = $x509certNode->textContent;
                        $x509cert = str_replace(array("\r", "\n", " ", "\t"), "", $x509cert);
                        $x509cert = "-----BEGIN CERTIFICATE-----\n".chunk_split($x509cert, 64, "\n")."-----END CERTIFICATE-----\n";
                        if ($objBaseKey === null) {
                            throw new Exception('Cannot load X509Data without a base key');
                        }
                        $objBaseKey->loadKey($x509cert, false, true);
                    }
                    break;
            }
        }
        return $objBaseKey;
    }

    /**
     * @param null|XMLSecurityKey $objBaseKey
     * @param null|DOMNode $node
     * @return null|XMLSecurityKey
     */
    public function locateKeyInfo(#[\SensitiveParameter] $objBaseKey=null, $node=null)
    {
        if (empty($node)) {
            $node = $this->rawNode;
        }
        return self::staticLocateKeyInfo(
            $objBaseKey,
            $node,
            0,
            $this->allowRSA15KeyTransport,
            $this->allowedKeyAlgorithms,
            $this->allowedDataAlgorithms
        );
    }
}
