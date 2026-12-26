from defusedxml import ElementTree as SafeET
from lxml import etree


def parse_xml_payload(xml_payload: bytes):
    safe_parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    _ = etree.fromstring(xml_payload, parser=safe_parser)
    return SafeET.fromstring(xml_payload)
