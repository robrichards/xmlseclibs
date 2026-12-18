--TEST--
Reference validation clears partial results when XPath lookup fails or its warning handler throws
--FILE--
<?php
require dirname(__DIR__).'/xmlseclibs.php';

use RobRichards\XMLSecLibs\XMLSecurityDSig;

function checkFailedBatch($handlerError)
{
    $document = new DOMDocument();
    $document->loadXML('<root><item Id="item">payload</item></root>');

    $signer = new XMLSecurityDSig();
    $transforms = array(XMLSecurityDSig::EXC_C14N);
    $signer->addReference($document, XMLSecurityDSig::SHA256, $transforms,
        array('force_uri' => true));
    $signer->addReference($document->documentElement->firstChild, XMLSecurityDSig::SHA256,
        $transforms, array('overwrite' => false));
    $signer->appendSignature($document->documentElement);

    $reader = new XMLSecurityDSig();
    $reader->locateSignature($document);
    $reader->idKeys = array('wsu:Id');

    $nodesAtWarning = null;
    set_error_handler(function ($severity, $message) use ($reader, $handlerError, &$nodesAtWarning) {
        if (strpos($message, 'Undefined namespace prefix') === false
            && strpos($message, 'Invalid expression') === false) {
            return false;
        }
        if ($nodesAtWarning === null) {
            $nodesAtWarning = $reader->getValidatedNodes();
        }
        if ($handlerError !== null) {
            throw $handlerError;
        }
        return true;
    }, E_WARNING);

    $failure = null;
    try {
        $reader->validateReference();
    } catch (Exception $error) {
        $failure = $error;
    } catch (Throwable $error) {
        $failure = $error;
    }
    restore_error_handler();

    if (!isset($nodesAtWarning[0]) || !$nodesAtWarning[0]->isSameNode($document)) {
        throw new RuntimeException('Expected the document reference to validate before the warning');
    }
    if ($handlerError === null) {
        if ($failure === null || get_class($failure) !== 'Exception' || $failure->getMessage() !== 'Reference validation failed') {
            throw new RuntimeException('Expected the controlled reference validation exception');
        }
    } elseif ($failure !== $handlerError) {
        throw new RuntimeException('Expected the original handler error to propagate');
    }
    if ($reader->getValidatedNodes() !== null) {
        throw new RuntimeException('Failed batch exposes partial results');
    }
}

checkFailedBatch(null);
checkFailedBatch(class_exists('Error', false) ? new Error('XPath warning') : new ErrorException('XPath warning'));

echo "Failed batches clear partial results\n";
?>
--EXPECT--
Failed batches clear partial results
