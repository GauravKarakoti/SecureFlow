from lxml import etree


def parse_xml_payload(xml_payload: bytes):
    parser = etree.XMLParser(resolve_entities=True)
    return etree.fromstring(xml_payload, parser=parser)
