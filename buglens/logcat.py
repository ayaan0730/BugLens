import re
from dataclasses import dataclass

# 12-11 03:46:54.397  system  1234  1250 E ActivityManager: ANR in ...
LINE_RE = re.compile(
    r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s+(?:(\S+)\s+)?(\d+)\s+(\d+)\s+([VDIWEFS])\s+(.*?)\s*:\s?(.*)$"
)


@dataclass
class LogLine:
    time: str
    uid: str
    pid: int
    tid: int
    level: str
    tag: str
    msg: str
    raw: str


def parse(lines):
    out = []
    for raw in lines:
        m = LINE_RE.match(raw)
        if m:
            out.append(LogLine(m[1], m[2] or "", int(m[3]), int(m[4]), m[5], m[6], m[7], raw))
    return out