from ..findings import Finding

STATUS = {0: "NONE", 1: "LIGHT", 2: "MODERATE", 3: "SEVERE",
          4: "CRITICAL", 5: "EMERGENCY", 6: "SHUTDOWN"}
SEVERITY = {1: "low", 2: "medium", 3: "high"}


def detect(report):
    status, override, temps = None, False, []
    for line in report.service("thermalservice"):
        s = line.strip()
        if s.startswith("Thermal Status:"):
            try:
                status = int(s.split(":", 1)[1])
            except ValueError:
                pass
        elif s.startswith("IsStatusOverride:"):
            override = "true" in s.lower()
        elif "mValue=" in s:
            temps.append(s)

    if not status:
        return []

    summary = (f"Device thermal status is {STATUS.get(status, status)} ({status}/6). "
               f"The system throttles CPU/GPU, so apps run slower and may stutter.")
    if override:
        summary += "  |  Note: status was overridden via 'cmd thermalservice' (test injection)."

    return [Finding(
        kind="thermal",
        severity=SEVERITY.get(status, "critical"),
        title=f"Thermal throttling: {STATUS.get(status, status)}",
        summary=summary,
        evidence=[f"Thermal Status: {status}", f"IsStatusOverride: {override}"] + temps[:8],
    )]