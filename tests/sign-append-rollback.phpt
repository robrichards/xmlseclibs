--TEST--
A failed sign() with a parent node leaves the document and the signer unchanged
--DESCRIPTION--
sign($key, $parent) appends the Signature before canonicalizing SignedInfo.
When signing then fails (key not loaded, public key, an exception from
signData()), the appended Signature is removed, the signer keeps its
previous template and the original exception is rethrown. A missing
canonicalization method is reported before anything is appended. A retry
with the same signer or with a new signer on the same parent adds exactly
one Signature, as the last child of the parent, and it verifies. A template
that already sits in the caller's document is put back where it was. A
failed sign() without a parent leaves SignatureMethod as it was. Covered in
default and legacy mode.
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class FailOnceSigner extends XMLSecurityDSig {
	public $failure = null;
	public function signData($objKey, $data) {
		if ($this->failure !== null) {
			$e = $this->failure;
			$this->failure = null;
			throw $e;
		}
		return parent::signData($objKey, $data);
	}
}

function keyType($legacy) {
	return $legacy ? XMLSecurityKey::RSA_SHA1 : XMLSecurityKey::RSA_SHA256;
}
function privateKey($legacy) {
	$k = new XMLSecurityKey(keyType($legacy), array('type' => 'private'));
	$k->loadKey(dirname(__FILE__) . '/privkey.pem', true);
	return $k;
}
function unloadedKey($legacy) {
	return new XMLSecurityKey(keyType($legacy), array('type' => 'private'));
}
function publicKey($legacy) {
	$k = new XMLSecurityKey(keyType($legacy), array('type' => 'public'));
	$k->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
	return $k;
}
function newDoc() {
	$doc = new DOMDocument();
	$doc->loadXML('<app:Response xmlns:app="urn:example:app" Id="r1"><app:Assertion>ok</app:Assertion></app:Response>');
	return $doc;
}
function newSigner($doc, $legacy, $canon = true) {
	$s = new FailOnceSigner();
	if ($legacy) {
		$s->enableLegacyMode();
	}
	if ($canon) {
		$s->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
	}
	$s->addReference(
		$doc->documentElement,
		$legacy ? XMLSecurityDSig::SHA1 : XMLSecurityDSig::SHA256,
		array(XMLSecurityDSig::ENVELOPED, XMLSecurityDSig::EXC_C14N),
		array('overwrite' => false)
	);
	return $s;
}
function signatureCount($doc) {
	return $doc->getElementsByTagNameNS(XMLSecurityDSig::XMLDSIGNS, 'Signature')->length;
}
function verify($doc, $legacy) {
	$v = new XMLSecurityDSig();
	if ($legacy) {
		$v->enableLegacyMode();
	}
	try {
		$nodes = $v->verifyDocument(publicKey($legacy), $doc);
		$sig = $doc->documentElement->lastChild;
		if (! $sig instanceof DOMElement || $sig->localName !== 'Signature'
			|| $sig->namespaceURI !== XMLSecurityDSig::XMLDSIGNS) {
			return 'not-last-child';
		}
		return (isset($nodes['r1']) && $nodes['r1'] === $doc->documentElement) ? 'ok' : 'wrong-node';
	} catch (Exception $e) {
		return $e->getMessage();
	}
}

$failures = array(
	'unloaded-key' => function ($s, $legacy) { return unloadedKey($legacy); },
	'public-key' => function ($s, $legacy) { return publicKey($legacy); },
	'signdata-exception' => function ($s, $legacy) {
		$s->failure = new RuntimeException('signing service unavailable');
		return privateKey($legacy);
	},
);

foreach (array(false, true) as $legacy) {
	$mode = $legacy ? 'legacy' : 'default';
	foreach ($failures as $name => $makeKey) {
		foreach (array('same', 'fresh') as $retry) {
			$doc = newDoc();
			$before = $doc->saveXML();
			$s = newSigner($doc, $legacy);
			$template = $s->sigNode;
			$templateXml = $template->ownerDocument->saveXML($template);
			$key = $makeKey($s, $legacy);
			$expected = $s->failure;
			$thrown = null;
			try {
				$s->sign($key, $doc->documentElement);
			} catch (Throwable $e) {
				$thrown = $e;
			}
			$exception = ($thrown !== null && ($expected === null || $thrown === $expected)) ? 'ok' : 'wrong';
			$dom = ($doc->saveXML() === $before) ? 'same' : 'changed';
			$state = ($s->sigNode === $template
				&& $template->ownerDocument->saveXML($template) === $templateXml) ? 'same' : 'changed';
			if ($retry === 'fresh') {
				$s = newSigner($doc, $legacy);
			}
			$s->sign(privateKey($legacy), $doc->documentElement);
			printf("%s %s %s: exception=%s dom=%s signer=%s signatures=%d verify=%s\n",
				$mode, $name, $retry, $exception, $dom, $state, signatureCount($doc), verify($doc, $legacy));
		}
	}

	/* Missing canonicalization method is reported before the append. */
	foreach (array('same', 'fresh') as $retry) {
		$doc = newDoc();
		$before = $doc->saveXML();
		$s = newSigner($doc, $legacy, false);
		$message = '';
		try {
			$s->sign(privateKey($legacy), $doc->documentElement);
		} catch (Exception $e) {
			$message = $e->getMessage();
		}
		$dom = ($doc->saveXML() === $before) ? 'same' : 'changed';
		if ($retry === 'fresh') {
			$s = newSigner($doc, $legacy);
		} else {
			$s->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
		}
		$s->sign(privateKey($legacy), $doc->documentElement);
		printf("%s no-canonical-method %s: message=%s dom=%s signatures=%d verify=%s\n",
			$mode, $retry, $message, $dom, signatureCount($doc), verify($doc, $legacy));
	}

	/* A template already placed in the caller's document is put back. */
	$doc = newDoc();
	$s = newSigner($doc, $legacy);
	$s->sigNode = $s->appendSignature($doc->documentElement->firstChild);
	$before = $doc->saveXML();
	$template = $s->sigNode;
	try {
		$s->sign(unloadedKey($legacy), $doc->documentElement);
	} catch (Exception $e) {
	}
	$dom = ($doc->saveXML() === $before) ? 'same' : 'changed';
	$place = ($s->sigNode === $template && $template->parentNode === $doc->documentElement->firstChild) ? 'restored' : 'moved';
	printf("%s template-in-document: dom=%s template=%s\n", $mode, $dom, $place);

	/* Without a parent node, SignatureMethod keeps its previous Algorithm. */
	$doc = newDoc();
	$s = newSigner($doc, $legacy);
	$xp = new DOMXPath($s->sigNode->ownerDocument);
	$xp->registerNamespace('ds', XMLSecurityDSig::XMLDSIGNS);
	$method = $xp->query('./ds:SignedInfo/ds:SignatureMethod', $s->sigNode)->item(0);
	try {
		$s->sign(unloadedKey($legacy), null);
	} catch (Exception $e) {
	}
	$algorithm = $method->hasAttribute('Algorithm') ? 'set' : 'absent';
	$s->sign(privateKey($legacy));
	$s->appendSignature($doc->documentElement);
	printf("%s no-parent: algorithm=%s signatures=%d verify=%s\n",
		$mode, $algorithm, signatureCount($doc), verify($doc, $legacy));
}
?>
--EXPECT--
default unloaded-key same: exception=ok dom=same signer=same signatures=1 verify=ok
default unloaded-key fresh: exception=ok dom=same signer=same signatures=1 verify=ok
default public-key same: exception=ok dom=same signer=same signatures=1 verify=ok
default public-key fresh: exception=ok dom=same signer=same signatures=1 verify=ok
default signdata-exception same: exception=ok dom=same signer=same signatures=1 verify=ok
default signdata-exception fresh: exception=ok dom=same signer=same signatures=1 verify=ok
default no-canonical-method same: message=Canonicalization method has not been set dom=same signatures=1 verify=ok
default no-canonical-method fresh: message=Canonicalization method has not been set dom=same signatures=1 verify=ok
default template-in-document: dom=same template=restored
default no-parent: algorithm=absent signatures=1 verify=ok
legacy unloaded-key same: exception=ok dom=same signer=same signatures=1 verify=ok
legacy unloaded-key fresh: exception=ok dom=same signer=same signatures=1 verify=ok
legacy public-key same: exception=ok dom=same signer=same signatures=1 verify=ok
legacy public-key fresh: exception=ok dom=same signer=same signatures=1 verify=ok
legacy signdata-exception same: exception=ok dom=same signer=same signatures=1 verify=ok
legacy signdata-exception fresh: exception=ok dom=same signer=same signatures=1 verify=ok
legacy no-canonical-method same: message=Canonicalization method has not been set dom=same signatures=1 verify=ok
legacy no-canonical-method fresh: message=Canonicalization method has not been set dom=same signatures=1 verify=ok
legacy template-in-document: dom=same template=restored
legacy no-parent: algorithm=absent signatures=1 verify=ok
