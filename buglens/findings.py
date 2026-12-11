from dataclasses import dataclass, field

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    kind: str            # "crash", "anr", "native_crash", ...
    severity: str        # critical / high / medium / low
    title: str
    package: str = ""
    time: str = ""
    summary: str = ""
    evidence: list[str] = field(default_factory=list)