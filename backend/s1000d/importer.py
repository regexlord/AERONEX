
import hashlib

from backend.s1000d.secure_xml import (
    parse_secure_xml,
    SecureXMLError
)


MAX_XML_SIZE = 20 * 1024 * 1024


class ImportValidationError(ValueError):
    pass


def parse_xml(data):

    try:
        root, metadata = parse_secure_xml(data)

    except SecureXMLError as exc:
        raise ImportValidationError(
            "Invalid or unsafe XML"
        ) from exc

    return root


def local_name(tag):
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def find_element(root, name):

    for element in root.iter():
        if local_name(element.tag) == name:
            return element

    return None


def required_element(root, name):

    element = find_element(root, name)

    if element is None:
        raise ImportValidationError(
            f"Missing element: {name}"
        )

    return element


def extract_metadata(data):

    try:
        root, xml_metadata = parse_secure_xml(data)
    except SecureXMLError as exc:
        raise ImportValidationError(
            "Invalid or unsafe XML"
        ) from exc

    if local_name(root.tag) != "dmodule":
        raise ImportValidationError(
            "Not an S1000D Data Module"
        )

    section = required_element(
        root, "identAndStatusSection"
    )

    address = required_element(section, "dmAddress")
    ident = required_element(address, "dmIdent")

    dm_code = required_element(ident, "dmCode")
    issue = required_element(ident, "issueInfo")
    language = required_element(ident, "language")

    title = required_element(address, "dmTitle")

    tech_name = required_element(title, "techName")
    info_name = find_element(title, "infoName")

    technical_name = "".join(
        tech_name.itertext()
    ).strip()

    information_name = (
        "".join(info_name.itertext()).strip()
        if info_name is not None else ""
    )

    if not technical_name:
        raise ImportValidationError("Empty title")

    fields = [
        "modelIdentCode",
        "systemDiffCode",
        "systemCode",
        "subSystemCode",
        "subSubSystemCode",
        "assyCode",
        "disassyCode",
        "disassyCodeVariant",
        "infoCode",
        "infoCodeVariant",
        "itemLocationCode"
    ]

    for field in fields:
        if not dm_code.get(field):
            raise ImportValidationError(
                f"Missing DMC field: {field}"
            )

    for element, attributes in [
        (issue, ["issueNumber", "inWork"]),
        (language, ["languageIsoCode", "countryIsoCode"])
    ]:
        for attribute in attributes:
            if not element.get(attribute):
                raise ImportValidationError(
                    f"Missing attribute: {attribute}"
                )

    return {
        "dm_code": dict(dm_code.attrib),
        "title": technical_name,
        "information_name": information_name,
        "issue_number": issue.get("issueNumber"),
        "in_work": issue.get("inWork"),
        "language": language.get("languageIsoCode"),
        "country": language.get("countryIsoCode"),
        "sha256": hashlib.sha256(data).hexdigest(),
        "file_size": len(data),
        "icn_entities": xml_metadata["entities"],
        "notations": xml_metadata["notations"]
    }


# DMC INTEGRATION V1

import re

from backend.s1000d.models import DataModuleCode
from backend.s1000d.dmc import build_dmc, DMCError


def extract_dmc(attributes):

    mapping = {
        "model_ident": "modelIdentCode",
        "system_diff": "systemDiffCode",
        "system": "systemCode",
        "subsystem": "subSystemCode",
        "sub_subsystem": "subSubSystemCode",
        "assembly": "assyCode",
        "disassembly": "disassyCode",
        "disassembly_variant": "disassyCodeVariant",
        "info_code": "infoCode",
        "info_variant": "infoCodeVariant",
        "item_location": "itemLocationCode"
    }

    try:
        values = {
            key: attributes[value]
            for key, value in mapping.items()
        }

        values["learn_code"] = attributes.get(
            "learnCode", ""
        )

        values["learn_event_code"] = attributes.get(
            "learnEventCode", ""
        )

        for field in ("learnCode", "learnEventCode"):
            if field in attributes and not attributes[field]:
                raise DMCError("Empty learning attribute")

        code = DataModuleCode(**values)

        return build_dmc(code)

    except (KeyError, ValueError, TypeError) as exc:
        raise ImportValidationError(
            "Invalid Data Module Code"
        ) from exc


def validate_metadata(metadata):

    result = dict(metadata)

    result["dmc"] = extract_dmc(
        result["dm_code"]
    )

    rules = {
        "issue_number": r"[0-9]{3}",
        "in_work": r"[0-9]{2}",
        "language": r"[a-z]{2}",
        "country": r"[A-Z]{2}"
    }

    for field, pattern in rules.items():

        value = result.get(field, "")

        if not isinstance(value, str) or not re.fullmatch(
            pattern, value
        ):
            raise ImportValidationError(
                f"Invalid metadata field: {field}"
            )

    result["module_identifier"] = (
        f'{result["dmc"]}_'
        f'{result["issue_number"]}-'
        f'{result["in_work"]}_'
        f'{result["language"]}-'
        f'{result["country"]}'
    )

    return result


def import_data_module(data):

    metadata = extract_metadata(data)

    return validate_metadata(metadata)
