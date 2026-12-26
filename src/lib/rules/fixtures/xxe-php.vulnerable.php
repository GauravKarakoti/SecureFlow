<?php

function parseSubmittedXml(string $xmlInput): SimpleXMLElement|false
{
    libxml_disable_entity_loader(false);
    return simplexml_load_string($xmlInput, 'SimpleXMLElement', LIBXML_NOENT);
}
