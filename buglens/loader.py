"""Load an Android bug report (.zip or .txt) and split it into sections."""
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

SECTION_RE = re.compile(r"^------ (.+?) ------$")
SERVICE_RE = re.compile(r"^DUMP OF SERVICE (?:CRITICAL |HIGH |NORMAL )?(\S+):$")
EXTRA_DIRS = ("FS/data/tombstones/", "FS/data/anr/")


@dataclass
class BugReport:
    source: Path
    sections: dict[str, list[str]] = field(default_factory=dict)   # "SYSTEM LOG" -> lines
    services: dict[str, list[str]] = field(default_factory=dict)   # "batterystats" -> lines
    extra_files: dict[str, str] = field(default_factory=dict)      # tombstones, ANR traces

    def section(self, name: str) -> list[str]:
        return self.sections.get(name, [])

    def service(self, name: str) -> list[str]:
        return self.services.get(name, [])


def load(path) -> BugReport:
    path = Path(path)
    report = BugReport(source=path)

    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            mains = [n for n in names
                     if "/" not in n and n.startswith("bugreport-") and n.endswith(".txt")]
            if not mains:
                raise ValueError("No bugreport-*.txt found inside the zip")
            main = max(mains, key=lambda n: z.getinfo(n).file_size)
            text = z.read(main).decode("utf-8", errors="replace")

            for n in names:
                if n.startswith(EXTRA_DIRS) and not n.endswith("/") and not n.endswith(".pb"):
                    report.extra_files[n] = z.read(n).decode("utf-8", errors="replace")
    else:
        text = path.read_text(encoding="utf-8", errors="replace")

    _parse(text, report)
    return report


def _parse(text: str, report: BugReport) -> None:
    current_section = "HEADER"          # lines before the first section (build info etc.)
    current_service = None
    report.sections[current_section] = []

    for line in text.splitlines():
        m = SECTION_RE.match(line)
        if m:
            if "was the duration of" in line:        # end-of-section marker
                current_section, current_service = None, None
                continue
            current_section = m.group(1).split(" (", 1)[0].strip()
            report.sections.setdefault(current_section, [])
            current_service = None
            continue

        if current_section is None:
            continue

        s = SERVICE_RE.match(line)
        if s:
            current_service = s.group(1)
            report.services.setdefault(current_service, [])
            continue
        if line.startswith("--------- ") and "was the duration of dumpsys" in line:
            current_service = None
            continue

        report.sections[current_section].append(line)
        if current_service:
            report.services[current_service].append(line)