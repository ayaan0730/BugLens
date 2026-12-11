from ..findings import Finding
from ..logcat import parse


def _main_thread_stack(report, pid):
    """Find the ANR trace for this pid and return the 'main' thread stack."""
    for name, text in report.extra_files.items():
        if "/anr/" not in name:
            continue
        header = f"----- pid {pid} "
        start = text.find(header) if pid else 0
        if start == -1:
            continue
        lines = text[start:].splitlines()
        for k, line in enumerate(lines):
            if line.startswith('"main"'):
                out = []
                for l2 in lines[k:k + 30]:
                    if not l2.strip():
                        break
                    out.append(l2)
                return out
    return []


def detect(report):
    logs = parse(report.section("SYSTEM LOG"))
    findings = []

    for i, ln in enumerate(logs):
        if ln.tag != "ActivityManager" or not ln.msg.startswith("ANR in "):
            continue

        package = ln.msg[len("ANR in "):].split(" ", 1)[0]
        block, pid, reason = [ln], "", ""
        for nxt in logs[i + 1:i + 80]:
            if nxt.tag != "ActivityManager" or nxt.pid != ln.pid:
                continue
            block.append(nxt)
            if nxt.msg.startswith("PID:"):
                pid = nxt.msg.split(":", 1)[1].strip()
            elif nxt.msg.startswith("Reason:"):
                reason = nxt.msg.split(":", 1)[1].strip()
            if len(block) >= 15:
                break
        reason = reason.split(" for MotionEvent(")[0].split(" for KeyEvent(")[0]
        stack = _main_thread_stack(report, pid)
        evidence = [b.raw for b in block]
        if stack:
            evidence += ["", "--- main thread (from ANR trace) ---"] + stack

        findings.append(Finding(
            kind="anr",
            severity="high",
            title=f"ANR in {package}",
            package=package,
            time=ln.time,
            summary=reason or "Application Not Responding",
            evidence=evidence,
        ))
    return findings