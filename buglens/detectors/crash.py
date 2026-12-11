from ..findings import Finding
from ..logcat import parse


def detect(report):
    logs = parse(report.section("SYSTEM LOG"))
    findings = []

    for i, ln in enumerate(logs):
        if ln.tag != "AndroidRuntime" or "FATAL EXCEPTION" not in ln.msg:
            continue

        # collect the rest of this crash block (same pid, AndroidRuntime tag)
        block = [ln]
        for nxt in logs[i + 1:i + 300]:
            if nxt.tag != "AndroidRuntime" or nxt.pid != ln.pid:
                continue
            if "FATAL EXCEPTION" in nxt.msg:
                break
            block.append(nxt)
            if len(block) >= 40:
                break

        msgs = [b.msg.strip() for b in block]
        package, exception = "", ""
        for j, m in enumerate(msgs):
            if m.startswith("Process:"):
                package = m.split("Process:", 1)[1].split(",")[0].strip()
                if j + 1 < len(msgs):
                    exception = msgs[j + 1]
                break

        root_cause = next((m for m in reversed(msgs) if m.startswith("Caused by:")), "")
        summary = exception or "FATAL EXCEPTION"
        if root_cause:
            summary += f"  |  Root cause: {root_cause[len('Caused by:'):].strip()}"

        findings.append(Finding(
            kind="crash",
            severity="critical",
            title=f"App crash in {package or 'unknown process'}",
            package=package,
            time=ln.time,
            summary=summary,
            evidence=[b.raw for b in block][:25],
        ))
    merged = {}
    for f in findings:
        key = (f.package, f.summary)
        if key in merged:
            first, n, _ = merged[key]
            merged[key] = (first, n + 1, f.time)
        else:
            merged[key] = (f, 1, f.time)

    out = []
    for first, n, last in merged.values():
        if n > 1:
            first.title += f" (x{n})"
            first.time = f"{first.time} -> {last}"
        out.append(first)
    return out