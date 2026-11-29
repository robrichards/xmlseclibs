--TEST--
decryptNode() dispatches RSA-1.5 EncryptedData and EncryptedKey to decryptData() overrides in their own context and restores the key's context
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/* A key whose decryption is done elsewhere (for example by a provider it supplies). */
class ProviderKey extends XMLSecurityKey
{
    public static $calls = array();
    public $result = null;

    public function decryptData($data)
    {
        self::$calls[] = static::class;
        return $this->result;
    }
}

/* A key that overrides decryptData() and delegates to the built-in implementation. */
class DelegatingKey extends XMLSecurityKey
{
    public function decryptData($data)
    {
        ProviderKey::$calls[] = static::class;
        return parent::decryptData($data);
    }
}

/*
 * A key that re-enters decryptDirectEncryptedData() once from inside the
 * context, then delegates. The outer call must still be in the context after
 * the inner call ends, so the delegation reaches the capability error.
 */
class ReentrantKey extends XMLSecurityKey
{
    private $depth = 0;
    public $inner = null;

    public function decryptData($data)
    {
        if ($this->depth === 0) {
            $this->depth++;
            try {
                $this->decryptDirectEncryptedData($data);
            } catch (Exception $e) {
                $this->inner = notSupported($e);
            } finally {
                $this->depth--;
            }
        }
        return parent::decryptData($data);
    }
}

/*
 * A provider override that, while handling direct data, decrypts an RSA-1.5
 * EncryptedKey with the same key through decryptNode(), then delegates the
 * direct-data call to the built-in implementation.
 */
class NestedUnwrapKey extends XMLSecurityKey
{
    public $configure = null;
    public $nested = false;
    public $log = array();

    public function decryptData($data)
    {
        if (! $this->nested) {
            $this->nested = true;
            $this->log[] = 'outer context ' . contextFlag($this);
            try {
                $this->log[] = 'inner unwrap ' . unwrapWith($this->configure, $this);
            } catch (Exception $e) {
                $this->log[] = 'inner unwrap ' . notSupported($e);
            } finally {
                $this->nested = false;
            }
            $this->log[] = 'after inner context ' . contextFlag($this);
        } else {
            $this->log[] = 'inner context ' . contextFlag($this);
        }
        return parent::decryptData($data);
    }
}

function notSupported(Exception $e)
{
    return str_starts_with($e->getMessage(), XMLSecurityKey::DIRECT_RSA15_DECRYPTION_UNSUPPORTED)
        ? 'not supported' : 'unexpected: ' . $e->getMessage();
}

function contextFlag(XMLSecurityKey $key)
{
    $p = new ReflectionProperty(XMLSecurityKey::class, 'decryptionContext');
    $value = $p->getValue($key);
    return $value === null ? 'clear' : $value;
}

function setContextFlag(XMLSecurityKey $key, $value)
{
    $p = new ReflectionProperty(XMLSecurityKey::class, 'decryptionContext');
    $p->setValue($key, $value);
}

function calls()
{
    $calls = implode(',', ProviderKey::$calls);
    ProviderKey::$calls = array();
    return $calls === '' ? 'none' : $calls;
}

function fixtureContext($configure)
{
    $doc = new DOMDocument();
    $doc->load(dirname(__FILE__) . '/fixtures/xmlseclibs-3.1.5/rsa15-direct-element.xml');
    $enc = new XMLSecEnc();
    $configure($enc);
    $encData = $enc->locateEncryptedData($doc);
    $enc->setNode($encData);
    $enc->type = $encData->getAttribute('Type');
    return array($doc, $enc);
}

function privateKey($class)
{
    $key = new $class(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
    $key->loadKey(dirname(__FILE__) . '/privkey.pem', true);
    return $key;
}

/* An RSA-1.5 EncryptedKey document (AES-256-GCM data) and its session key. */
function encryptedKeyDocument()
{
    $dom = new DOMDocument();
    $dom->load(dirname(__FILE__) . '/basic-doc.xml');
    $session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
    $session->generateSessionKey();
    $pub = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'public'));
    $pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    $e = new XMLSecEnc();
    $e->setNode($dom->documentElement);
    $e->encryptKey($pub, $session);
    $e->type = XMLSecEnc::Element;
    $e->encryptNode($session);
    return array($dom, $session->key);
}

function unwrapWith($configure, XMLSecurityKey $wrapKey)
{
    list($dom, $sessionKey) = encryptedKeyDocument();
    $x = new DOMXPath($dom);
    $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
    $keyCtx = new XMLSecEnc();
    $configure($keyCtx);
    $keyCtx->setNode($x->query('//xenc:EncryptedKey')->item(0));
    $wrapKey->isEncrypted = true;
    return $keyCtx->decryptKey($wrapKey) === $sessionKey ? 'session key' : 'other';
}

$modes = array(
    'legacy' => function ($enc) { $enc->enableLegacyMode(); },
    'opt-in' => function ($enc) {
        $enc->allowRSA15KeyTransport = true;
        $enc->allowedKeyAlgorithms[] = XMLSecurityKey::RSA_1_5;
    },
);

/* RSA-1.5 not enabled: the policy check runs first and no key method is called. */
list($doc, $enc) = fixtureContext(function ($enc) {});
$key = privateKey('ProviderKey');
$key->result = '<Item>from provider</Item>';
try {
    $enc->decryptNode($key, false);
} catch (Exception $e) {
    echo 'default: ' . (str_starts_with($e->getMessage(), 'RSA-1.5 key transport is disabled') ? 'policy rejection' : $e->getMessage())
        . ', calls ' . calls() . "\n";
}

foreach ($modes as $label => $configure) {
    /* (a) An override that decrypts by itself is called and its result used. */
    list($doc, $enc) = fixtureContext($configure);
    $key = privateKey('ProviderKey');
    $key->result = '<Item>from provider</Item>';
    $out = $enc->decryptNode($key, false);
    echo "$label provider raw: " . calls() . ' -> ' . $out . ', context ' . contextFlag($key) . "\n";
    $enc->decryptNode($key, true);
    echo "$label provider replace: " . calls() . ' -> ' . $doc->saveXML($doc->documentElement) . "\n";

    /* (b) An override that delegates to parent::decryptData() gets the capability error. */
    foreach (array('raw' => false, 'replace' => true) as $replaceLabel => $replace) {
        list($doc, $enc) = fixtureContext($configure);
        $before = $doc->saveXML();
        $key = privateKey('DelegatingKey');
        try {
            $enc->decryptNode($key, $replace);
            echo "$label delegating $replaceLabel: unexpected success\n";
        } catch (Exception $e) {
            echo "$label delegating $replaceLabel: " . calls() . ' -> ' . notSupported($e)
                . ', document ' . ($doc->saveXML() === $before ? 'unchanged' : 'changed')
                . ', context ' . contextFlag($key) . "\n";
        }
    }

    /*
     * (c) Reuse the same keys after that exception: ordinary decryptData()
     * and EncryptedKey decryption work as before.
     */
    foreach (array(XMLSecurityKey::class, DelegatingKey::class) as $class) {
        list($doc, $enc) = fixtureContext($configure);
        $key = privateKey($class);
        try {
            $enc->decryptNode($key, false);
        } catch (Exception $e) {
            $first = notSupported($e);
        }
        $pub = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'public'));
        $pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
        $plain = str_repeat('s', 32);
        $direct = $key->decryptData($pub->encryptData($plain)) === $plain ? 'exact' : 'differs';
        $unwrapped = unwrapWith($configure, $key);
        calls();
        $short = $class === XMLSecurityKey::class ? 'XMLSecurityKey' : $class;
        echo "$label reuse $short: first $first, decryptData $direct, EncryptedKey $unwrapped, context " . contextFlag($key) . "\n";
    }

    /* (d) EncryptedKey decryption through each subclass is unchanged. */
    echo "$label encryptedkey DelegatingKey: " . unwrapWith($configure, privateKey('DelegatingKey')) . ', calls ' . calls() . "\n";

    /* (e) The previous context value is restored, not cleared. */
    list($doc, $enc) = fixtureContext($configure);
    $key = privateKey('ReentrantKey');
    try {
        $enc->decryptNode($key, false);
        echo "$label reentrant: unexpected success\n";
    } catch (Exception $e) {
        echo "$label reentrant: inner {$key->inner}, outer " . notSupported($e) . ', context ' . contextFlag($key) . "\n";
    }
    /*
     * (f) An EncryptedKey decrypted with the same key during a direct-data
     * dispatch gets its own context: the inner unwrap recovers the session
     * key, and the outer delegation still gets the capability error.
     */
    list($doc, $enc) = fixtureContext($configure);
    $key = privateKey('NestedUnwrapKey');
    $key->configure = $configure;
    try {
        $enc->decryptNode($key, false);
        $outer = 'unexpected success';
    } catch (Exception $e) {
        $outer = notSupported($e);
    }
    echo "$label nested unwrap: " . implode(', ', $key->log) . ", outer $outer, context " . contextFlag($key) . "\n";

    /* (e, continued) A context that was already set is restored, not cleared. */
    list($doc, $enc) = fixtureContext($configure);
    $key = privateKey(XMLSecurityKey::class);
    setContextFlag($key, 'direct-data');
    try {
        $enc->decryptNode($key, false);
    } catch (Exception $e) {
        echo "$label preset: " . notSupported($e) . ', context ' . contextFlag($key) . "\n";
    }
}

/* (g) A symmetric key subclass is called as before. */
$dom = new DOMDocument();
$dom->loadXML('<Root><Item>symmetric payload</Item></Root>');
$session = new XMLSecurityKey(XMLSecurityKey::AES256_GCM);
$session->generateSessionKey();
$e = new XMLSecEnc();
$e->setNode($dom->documentElement->firstChild);
$e->type = XMLSecEnc::Element;
$e->encryptNode($session);
$d = new XMLSecEnc();
$encData = $d->locateEncryptedData($dom);
$d->setNode($encData);
$d->type = $encData->getAttribute('Type');
$key = new DelegatingKey(XMLSecurityKey::AES256_GCM);
$key->loadKey($session->key);
$out = $d->decryptNode($key, false);
echo 'symmetric: ' . calls() . ' -> ' . $out . ', context ' . contextFlag($key) . "\n";
?>
--EXPECT--
default: policy rejection, calls none
legacy provider raw: ProviderKey -> <Item>from provider</Item>, context clear
legacy provider replace: ProviderKey -> <Root xmlns="urn:xmlseclibs-3.1.5"><Item>from provider</Item></Root>
legacy delegating raw: DelegatingKey -> not supported, document unchanged, context clear
legacy delegating replace: DelegatingKey -> not supported, document unchanged, context clear
legacy reuse XMLSecurityKey: first not supported, decryptData exact, EncryptedKey session key, context clear
legacy reuse DelegatingKey: first not supported, decryptData exact, EncryptedKey session key, context clear
legacy encryptedkey DelegatingKey: session key, calls DelegatingKey
legacy reentrant: inner not supported, outer not supported, context clear
legacy nested unwrap: outer context direct-data, inner context encrypted-key, inner unwrap session key, after inner context direct-data, outer not supported, context clear
legacy preset: not supported, context direct-data
opt-in provider raw: ProviderKey -> <Item>from provider</Item>, context clear
opt-in provider replace: ProviderKey -> <Root xmlns="urn:xmlseclibs-3.1.5"><Item>from provider</Item></Root>
opt-in delegating raw: DelegatingKey -> not supported, document unchanged, context clear
opt-in delegating replace: DelegatingKey -> not supported, document unchanged, context clear
opt-in reuse XMLSecurityKey: first not supported, decryptData exact, EncryptedKey session key, context clear
opt-in reuse DelegatingKey: first not supported, decryptData exact, EncryptedKey session key, context clear
opt-in encryptedkey DelegatingKey: session key, calls DelegatingKey
opt-in reentrant: inner not supported, outer not supported, context clear
opt-in nested unwrap: outer context direct-data, inner context encrypted-key, inner unwrap session key, after inner context direct-data, outer not supported, context clear
opt-in preset: not supported, context direct-data
symmetric: DelegatingKey -> <Item>symmetric payload</Item>, context clear
