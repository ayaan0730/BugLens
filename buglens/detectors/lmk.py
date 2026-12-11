import re
from collections import Counter
from ..findings import Finding
from ..logcat import parse

KILL_RE = re.compile(
    r"Kill '([^']+)' \((\d+)\), uid (\d+), oom_score_adj (-?\d+) to free (\d+)kB rss"
    r"(?:, (\d+)kB swap)?; reason: (.*)"
)
# oom_score_adj: 0 = foreground, 100 = visible, 200 = perceptible, 900+ = cached/background


def detect(report):
    kills = []
    for ln in parse(report.section("SYSTEM LOG")):
        if ln.tag == "lowmemorykiller":
            m = KILL_RE.search(ln.msg)
            if m:
                kills.append((ln, m))
    if not kills:
        return []

    freed_mb = sum(int(m[5]) for _, m in kills) / 1024
    important = [(ln, m) for ln, m in kills if int(m[4]) <= 200]
    reasons = sorted({m[7].strip() for _, m in kills})
    top = Counter(m[1] for _, m in kills).most_common(5)

    summary = (f"{len(kills)} process(es) killed by lmkd, ~{freed_mb:.0f} MB freed. "
               f"Reason: {'; '.join(reasons)}. "
               f"Most killed: {', '.join(f'{n} x{c}' for n, c in top)}")
    big = max(kills, key=lambda k: int(k[1][5]))[1]
    summary += f". Biggest victim: {big[1]} ({int(big[5]) / 1024:.0f} MB RSS) - likely the memory hog"    
    if important:
        summary += f"  |  {len(important)} foreground/visible kill(s) - the user would notice this!"

    ordered = important + [k for k in kills if k not in important]
    return [Finding(
        kind="low_memory",
        severity="high" if important else ("medium" if len(kills) >= 5 else "low"),
        title=f"Low-memory kills ({len(kills)})",
        package=", ".join(n for n, _ in top),
        time=f"{kills[0][0].time} -> {kills[-1][0].time}",
        summary=summary,
        evidence=[ln.raw for ln, _ in ordered][:15],
    )]