from ..findings import Finding


def detect(report):
    findings = []
    for name, text in report.extra_files.items():
        if "/tombstones/" not in name:
            continue

        process = signal = abort = timestamp = ""
        frames, in_backtrace = [], False

        for line in text.splitlines():
            s = line.strip()
            if in_backtrace:
                if s.startswith("#"):
                    frames.append(s)
                    continue
                if frames:
                    in_backtrace = False
            if s.startswith("Timestamp:"):
                timestamp = s.split(":", 1)[1].strip()
            elif s.startswith("Cmdline:"):
                process = s.split(":", 1)[1].strip()
            elif s.startswith("pid:") and ">>>" in s and not process:
                process = s.split(">>>")[1].split("<<<")[0].strip()
            elif s.startswith("signal ") and not signal:
                signal = s
            elif s.startswith("Abort message:"):
                abort = s.split(":", 1)[1].strip()
            elif s == "backtrace:" and not frames:
                in_backtrace = True

        summary = signal or "Native crash"
        if "SI_USER" in signal:
            summary += "  |  Note: signal was sent by another process (kill), not a real memory fault"
        if abort:
            summary += f"  |  Abort: {abort}"

        findings.append(Finding(
            kind="native_crash",
            severity="low" if "SI_USER" in signal else "critical",
            title=f"Native crash in {process or 'unknown process'}",
            package=process,
            time=timestamp,
            summary=summary,
            evidence=[f"[{name}]", signal] + frames[:12],
        ))
    return findings