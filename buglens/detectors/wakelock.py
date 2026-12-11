import re
from datetime import datetime
from ..findings import Finding
from ..logcat import parse
from .lmk import KILL_RE

LONG_HOLD_MS = 60_000                 # flag anything held > 1 minute in one go
DEATH_WINDOW_S = 3                    # REL within 3s after process death = leak
SKIP_PREFIXES = ("PowerManager", "emulator_wake_lock", "dumpstate_wakelock",
                 "SuspendLockout", "radio-interface", "ApmAudio", "ApmOutput")

HELD_RE = re.compile(r"PARTIAL_WAKE_LOCK\s+'([^']+)'.*?ACQ=-?(\S+).*?\(uid=(\d+)")
DUR_RE = re.compile(r"(\d+)(h|ms|m|s)")
# "  12-11 04:46:17.387 - 10209 (com.buglens.app) - ACQ BugLens:LeakyWakelock (partial)"
WL_LOG_RE = re.compile(
    r"^\s*(\d\d-\d\d \d\d:\d\d:\d\d\.\d+) - (\d+) \(([^)]*)\) - (ACQ|REL) (.+?)(?: \(([^)]*)\))?\s*$"
)


def _to_ms(text):
    mult = {"h": 3_600_000, "m": 60_000, "s": 1000, "ms": 1}
    return sum(int(n) * mult[u] for n, u in DUR_RE.findall(text))


def _ts(text):
    # logcat has no year; Python 3.15 requires one. 2000 is a leap year, so Feb 29 parses too.
    return datetime.strptime("2000-" + text.strip(), "%Y-%m-%d %H:%M:%S.%f")

def _deaths(report):
    """package -> [(time, reason, raw line)] for crashes and lmkd kills."""
    deaths = {}
    for ln in parse(report.section("SYSTEM LOG")):
        if ln.tag == "lowmemorykiller":
            m = KILL_RE.search(ln.msg)
            if m:
                deaths.setdefault(m[1], []).append((_ts(ln.time), "was killed by lmkd (low memory)", ln.raw))
        elif ln.tag == "AndroidRuntime" and ln.msg.startswith("Process:"):
            pkg = ln.msg.split("Process:", 1)[1].split(",")[0].strip()
            deaths.setdefault(pkg, []).append((_ts(ln.time), "crashed", ln.raw))
    return deaths


def _wakeup_sources(report):
    """Parse the '| name | pid | type | status | count | total | max | ...' table."""
    rows = {}
    for lines in report.sections.values():
        for line in lines:
            if not line.lstrip().startswith("|"):
                continue
            cols = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cols) < 7 or not cols[5].endswith("ms") or not cols[6].endswith("ms"):
                continue
            try:
                total, longest = int(cols[5][:-2]), int(cols[6][:-2])
            except ValueError:
                continue
            rows[cols[0]] = {"type": cols[2], "status": cols[3], "count": cols[4],
                             "total": total, "max": longest, "raw": line.strip()}
    return rows


def _app_wakelock_history(report):
    """Pair ACQ/REL events from the wake lock log and find long holds and leaks."""
    deaths = _deaths(report)
    events, seen = [], set()
    for lines in report.sections.values():
        for line in lines:
            if " - ACQ " not in line and " - REL " not in line:
                continue
            m = WL_LOG_RE.match(line)
            if m and m.groups()[:5] not in seen:
                seen.add(m.groups()[:5])
                events.append(m)
    events.sort(key=lambda m: m[1])

    candidates, open_locks = [], {}
    for m in events:
        t, uid, pkg, action, tag, flags = m.groups()
        key = (uid, tag)
        if action == "ACQ":
            if flags and "partial" not in flags:
                continue
            open_locks[key] = m
            continue
        if key not in open_locks:
            continue

        acq = open_locks.pop(key)
        start, end = _ts(acq[1]), _ts(t)
        held_s = (end - start).total_seconds()
        cause = next(((reason, raw) for d, reason, raw in deaths.get(pkg, [])
                      if 0 <= (end - d).total_seconds() <= DEATH_WINDOW_S), None)
        if held_s * 1000 < LONG_HOLD_MS and not cause:
            continue
        candidates.append({"acq": acq, "rel": m, "pkg": pkg, "tag": tag,
                           "start": start, "end": end, "held": held_s, "cause": cause})

    # Clock-gap filter: >= 3 different wakelocks that started AND ended together
    # means the device was suspended or the clock jumped - not real long holds.
    def together(a, b):
        return (abs((a["start"] - b["start"]).total_seconds()) <= 2 and
                abs((a["end"] - b["end"]).total_seconds()) <= 2)

    plain = [c for c in candidates if not c["cause"]]
    gap = [c for c in plain if sum(together(c, o) for o in plain) >= 3]

    findings = []
    for c in candidates:
        if c in gap:
            continue
        summary = f"{c['pkg']} held partial wakelock '{c['tag']}' for {c['held']:.0f}s."
        if c["cause"]:
            summary += (f" The app never released it - Android freed it only when the process "
                        f"{c['cause'][0]}. This is a wakelock leak.")
        findings.append(Finding(
            kind="wakelock",
            severity="high" if c["held"] >= 600 else "medium",
            title=f"{'Leaked' if c['cause'] else 'Long'} wakelock: {c['tag']}",
            package=c["pkg"],
            time=c["acq"][1],
            summary=summary,
            evidence=[c["acq"][0].strip(), c["rel"][0].strip()] + ([c["cause"][1]] if c["cause"] else []),
        ))

    if gap:
        g0 = gap[0]
        tags = ", ".join(sorted({c["tag"] for c in gap}))
        findings.append(Finding(
            kind="clock_gap",
            severity="low",
            title=f"Clock gap: {len(gap)} wakelocks released together",
            time=f"{g0['acq'][1]} -> {g0['rel'][1]}",
            summary=(f"{len(gap)} unrelated wakelocks ({tags}) were acquired and released at the same "
                     f"moments, {g0['held'] / 60:.0f} min apart. The device or emulator was suspended "
                     f"(or its clock jumped), so these were ignored as leaks."),
            evidence=[line for c in gap for line in (c["acq"][0].strip(), c["rel"][0].strip())][:12],
        ))
    return findings


def detect(report):
    findings = []

    # 1) Kernel / native wakeup sources
    for name, r in _wakeup_sources(report).items():
        if name.startswith(SKIP_PREFIXES) or r["max"] < LONG_HOLD_MS:
            continue
        findings.append(Finding(
            kind="wakelock",
            severity="high" if r["max"] >= 10 * 60_000 else "medium",
            title=f"Long wakelock: {name}",
            package=name,
            summary=(f"{r['type']} wakelock held for {r['max'] / 1000:.0f}s in one stretch "
                     f"(total {r['total'] / 1000:.0f}s, acquired {r['count']}x, now {r['status']}). "
                     f"Keeps the CPU awake and drains the battery."),
            evidence=[r["raw"]],
        ))

    # 2) App wakelocks from history (catches leaks even after the app died)
    findings += _app_wakelock_history(report)

    # 3) App wakelocks still held right now
    for line in report.service("power"):
        m = HELD_RE.search(line)
        if m and _to_ms(m[2]) >= LONG_HOLD_MS:
            findings.append(Finding(
                kind="wakelock",
                severity="high",
                title=f"App wakelock still held: {m[1]}",
                package=f"uid {m[3]}",
                summary=f"Partial wakelock '{m[1]}' held for {_to_ms(m[2]) / 1000:.0f}s and not yet released.",
                evidence=[line.strip()],
            ))
    return findings