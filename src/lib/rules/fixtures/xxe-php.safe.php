<?php

function parseSubmittedXml(string $xmlInput): DOMDocument
{
    libxml_disable_entity_loader(true);
    $dom = new DOMDocument();
    $dom->loadXML($xmlInput, LIBXML_NONET);
    return $dom;
}
