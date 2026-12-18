from dataclasses import dataclass


@dataclass(frozen=True)
class DataModuleCode:
    model_ident: str
    system_diff: str
    system: str
    subsystem: str
    sub_subsystem: str
    assembly: str
    disassembly: str
    disassembly_variant: str
    info_code: str
    info_variant: str
    item_location: str
    learn_code: str = ""
    learn_event_code: str = ""


@dataclass(frozen=True)
class DataModuleIdentity:
    dmc: DataModuleCode
    issue_number: str
    in_work: str
    language: str
    country: str
