
import re
from xml.parsers import expat
from lxml import etree

MAX_XML_SIZE = 20 * 1024 * 1024
MAX_ENTITIES = 1000

ALLOWED_MEDIA = {
    "cgm", "jpg", "jpeg", "png", "gif"
}

ICN_PATTERN = re.compile(
    r"ICN-[A-Z0-9]+(?:-[A-Z0-9]+)+"
)


class SecureXMLError(ValueError):
    pass


class BlockExternalResolver(etree.Resolver):

    def resolve(self, url, public_id, context):
        raise SecureXMLError(
            "External resource access blocked"
        )


def inspect_xml(data):

    if not isinstance(data, bytes):
        raise SecureXMLError("XML input must be bytes")

    if not data:
        raise SecureXMLError("Empty XML input")

    if len(data) > MAX_XML_SIZE:
        raise SecureXMLError("XML size limit exceeded")

    entities = {}
    notations = {}

    parser = expat.ParserCreate()

    parser.SetParamEntityParsing(
        expat.XML_PARAM_ENTITY_PARSING_NEVER
    )

    def reject(*args):
        raise SecureXMLError(
            "Forbidden XML declaration or reference"
        )

    def on_doctype(name, system_id, public_id, internal):

        if system_id is not None or public_id is not None:
            raise SecureXMLError("External DTD blocked")

    def on_notation(name, base, system_id, public_id):

        if name.lower() not in ALLOWED_MEDIA:
            raise SecureXMLError("Unsupported notation")

        if name in notations:
            raise SecureXMLError("Duplicate notation")

        notations[name] = {
            "system_id": system_id,
            "public_id": public_id
        }

    def on_entity(
        name,
        is_parameter,
        value,
        base,
        system_id,
        public_id,
        notation
    ):

        if is_parameter:
            raise SecureXMLError("Parameter entity blocked")

        if value is not None:
            raise SecureXMLError("Internal entity blocked")

        if not system_id or not notation:
            raise SecureXMLError("Parsed entity blocked")

        if public_id is not None:
            raise SecureXMLError("Public entity blocked")

        if not ICN_PATTERN.fullmatch(name):
            raise SecureXMLError("Invalid ICN name")

        if notation.lower() not in ALLOWED_MEDIA:
            raise SecureXMLError("Unsupported media type")

        expected = name + "." + notation

        if system_id.lower() != expected.lower():
            raise SecureXMLError("Invalid ICN media filename")

        if name in entities:
            raise SecureXMLError("Duplicate entity")

        if len(entities) >= MAX_ENTITIES:
            raise SecureXMLError("Entity limit exceeded")

        entities[name] = {
            "icn": name,
            "filename": system_id,
            "notation": notation
        }

    parser.StartDoctypeDeclHandler = on_doctype
    parser.EntityDeclHandler = on_entity
    parser.NotationDeclHandler = on_notation

    parser.ExternalEntityRefHandler = reject
    parser.SkippedEntityHandler = reject
    parser.ElementDeclHandler = reject
    parser.AttlistDeclHandler = reject

    try:
        parser.Parse(data, True)

    except expat.ExpatError as exc:
        raise SecureXMLError(
            "Malformed or unsupported XML: " + str(exc)
        ) from exc

    for entity in entities.values():

        if entity["notation"] not in notations:
            raise SecureXMLError("Undeclared notation")

    return {
        "entities": list(entities.values()),
        "notations": notations
    }


def parse_secure_xml(data):

    metadata = inspect_xml(data)

    parser = etree.XMLParser(
        resolve_entities=False,
        load_dtd=False,
        no_network=True,
        recover=False,
        huge_tree=False,
        attribute_defaults=False,
        dtd_validation=False
    )

    parser.resolvers.add(BlockExternalResolver())

    try:
        root = etree.fromstring(data, parser=parser)

    except etree.XMLSyntaxError as exc:
        raise SecureXMLError(
            "XML parsing failed"
        ) from exc

    return root, metadata
