--TEST--
Direct RSA-1.5 encryption with the opt-in is send-only: the built-in key declines it and a provider-backed reader recovers it
--FILE--
<?php
require(dirname(__FILE__) . '/../xmlseclibs.php');
use RobRichards\XMLSecLibs\XMLSecEnc;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;

/* A reader that decrypts with its own RSA code, for a controlled conversion. */
class ProviderReaderKey extends XMLSecurityKey
{
    public function decryptData($data)
    {
        $key = PublicKeyLoader::load(file_get_contents(dirname(__FILE__) . '/privkey.pem'));
        return $key->withPadding(RSA::ENCRYPTION_PKCS1)->decrypt($data);
    }
}

function encryptDirect($xml, $type, $configure)
{
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $item = $doc->documentElement->firstChild;
    $plain = ($type === XMLSecEnc::Element) ? $doc->saveXML($item) : $doc->saveXML($item->firstChild);
    $pub = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'public'));
    $pub->loadKey(dirname(__FILE__) . '/mycert.pem', true, true);
    $enc = new XMLSecEnc();
    $configure($enc);
    $enc->setNode($item);
    $enc->type = $type;
    $enc->encryptNode($pub);
    return array($doc, $plain);
}

function decryptDirect($doc, $key, $replace)
{
    $enc = (new XMLSecEnc())->enableLegacyMode();
    $encData = $enc->locateEncryptedData($doc);
    $enc->setNode($encData);
    $enc->type = $encData->getAttribute('Type');
    return $enc->decryptNode($key, $replace);
}

$senders = array(
    'opt-in' => function ($enc) { $enc->allowRSA15KeyTransport = true; },
    'legacy' => function ($enc) { $enc->enableLegacyMode(); },
);
$types = array('Element' => XMLSecEnc::Element, 'Content' => XMLSecEnc::Content);
$texts = array(1, 11, 19, 32, 200);
foreach ($senders as $sender => $configure) {
    foreach ($types as $typeLabel => $type) {
        $line = array();
        foreach ($texts as $n) {
            $xml = '<Root><Item>' . str_repeat('p', $n) . '</Item></Root>';
            list($doc, $plain) = encryptDirect($xml, $type, $configure);
            $x = new DOMXPath($doc);
            $x->registerNamespace('xenc', XMLSecEnc::XMLENCNS);
            $shape = ($x->query('//xenc:EncryptedData/xenc:EncryptionMethod/@Algorithm')->item(0)->nodeValue === XMLSecurityKey::RSA_1_5
                && $x->query('//xenc:EncryptedKey')->length === 0) ? 'rsa-1_5' : 'other';

            /* Built-in key, legacy reader: declined, document unchanged. */
            $builtin = new XMLSecurityKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
            $builtin->loadKey(dirname(__FILE__) . '/privkey.pem', true);
            $before = $doc->saveXML();
            $declined = 0;
            foreach (array(false, true) as $replace) {
                try {
                    decryptDirect($doc, $builtin, $replace);
                } catch (Exception $e) {
                    if (str_starts_with($e->getMessage(), XMLSecurityKey::DIRECT_RSA15_DECRYPTION_UNSUPPORTED)
                        && $doc->saveXML() === $before) {
                        $declined++;
                    }
                }
            }

            /* Provider-backed reader: exact content, then exact document. */
            $provider = new ProviderReaderKey(XMLSecurityKey::RSA_1_5, array('type' => 'private'));
            $exact = decryptDirect($doc, $provider, false) === $plain ? 'exact' : 'differs';
            decryptDirect($doc, $provider, true);
            $exact .= $doc->saveXML($doc->documentElement) === $xml ? '+doc' : '+doc-differs';

            $line[] = strlen($plain) . ":$shape/" . ($declined === 2 ? 'declined' : 'not declined') . "/$exact";
        }
        echo "$sender $typeLabel: " . implode(', ', $line) . "\n";
    }
}
?>
--EXPECT--
opt-in Element: 14:rsa-1_5/declined/exact+doc, 24:rsa-1_5/declined/exact+doc, 32:rsa-1_5/declined/exact+doc, 45:rsa-1_5/declined/exact+doc, 213:rsa-1_5/declined/exact+doc
opt-in Content: 1:rsa-1_5/declined/exact+doc, 11:rsa-1_5/declined/exact+doc, 19:rsa-1_5/declined/exact+doc, 32:rsa-1_5/declined/exact+doc, 200:rsa-1_5/declined/exact+doc
legacy Element: 14:rsa-1_5/declined/exact+doc, 24:rsa-1_5/declined/exact+doc, 32:rsa-1_5/declined/exact+doc, 45:rsa-1_5/declined/exact+doc, 213:rsa-1_5/declined/exact+doc
legacy Content: 1:rsa-1_5/declined/exact+doc, 11:rsa-1_5/declined/exact+doc, 19:rsa-1_5/declined/exact+doc, 32:rsa-1_5/declined/exact+doc, 200:rsa-1_5/declined/exact+doc
