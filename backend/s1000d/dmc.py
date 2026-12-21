import re

from backend.s1000d.models import DataModuleCode


class DMCError(ValueError):
    pass


STANDARD_ISSUE = "5.0"


PATTERN = re.compile(
    r"DMC-"
    r"(?P<model_ident>[A-Z0-9]{2,14})-"
    r"(?P<system_diff>[A-Z0-9]{1,4})-"
    r"(?P<system>[A-Z0-9]{2,3})-"
    r"(?P<subsystem>[A-Z0-9])"
    r"(?P<sub_subsystem>[A-Z0-9])-"
    r"(?P<assembly>[A-Z0-9]{2}|[A-Z0-9]{4})-"
    r"(?P<disassembly>[A-Z0-9]{2})"
    r"(?P<disassembly_variant>[A-Z0-9]{1,3})-"
    r"(?P<info_code>[A-Z0-9]{3})"
    r"(?P<info_variant>[A-Z0-9])-"
    r"(?P<item_location>[ABCDT])"
    r"(?:-(?P<learn_code>[TH][A-Z0-9]{2})"
    r"(?P<learn_event_code>[ABCDE]))?"
)


def parse_dmc(value: str) -> DataModuleCode:

    if not isinstance(value, str):
        raise DMCError("DMC must be a string")

    value = value.strip()

    if not value.isascii():
        raise DMCError("DMC must contain ASCII characters")

    value = value.upper()

    match = PATTERN.fullmatch(value)

    if not match:
        raise DMCError("Invalid DMC format")

    fields = match.groupdict(default="")

    return DataModuleCode(**fields)


def build_dmc(code: DataModuleCode) -> str:

    if not isinstance(code, DataModuleCode):
        raise DMCError("Invalid DataModuleCode object")

    if not all(
        isinstance(value, str)
        for value in vars(code).values()
    ):
        raise DMCError("DMC fields must be strings")

    if bool(code.learn_code) != bool(code.learn_event_code):
        raise DMCError(
            "Learning code and event code must be paired"
        )

    value = (
        f"DMC-{code.model_ident}-"
        f"{code.system_diff}-"
        f"{code.system}-"
        f"{code.subsystem}{code.sub_subsystem}-"
        f"{code.assembly}-"
        f"{code.disassembly}{code.disassembly_variant}-"
        f"{code.info_code}{code.info_variant}-"
        f"{code.item_location}"
    )

    if code.learn_code:
        value += (
            f"-{code.learn_code}"
            f"{code.learn_event_code}"
        )

    parsed = parse_dmc(value)

    if parsed != code:
        raise DMCError(
            "Invalid or noncanonical DMC fields"
        )

    return value


def normalize_dmc(value: str) -> str:
    return build_dmc(parse_dmc(value))


def is_valid_dmc(value: str) -> bool:

    try:
        parse_dmc(value)
        return True

    except DMCError:
        return False
