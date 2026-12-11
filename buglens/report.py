from collections import Counter
from datetime import datetime
from pathlib import Path
from jinja2 import Environment, FileSystemLoader

KIND_LABEL = {
    "clock_gap": "Timeline",
    "crash": "App crash", "anr": "ANR", "native_crash": "Native crash",
    "low_memory": "Low memory", "wakelock": "Battery drain", "thermal": "Thermal",
}

HINTS = {
        "clock_gap": "Timestamps across this gap are unreliable. Check whether the device slept, the emulator was paused, or the time was changed manually before trusting durations here.",
    "crash": "Open the first stack frame from your own package and check the 'Caused by' line for the real root cause.",
    "anr": "The main thread was blocked for more than 5 s. Read the main-thread stack: move disk, network, locks and heavy work off the UI thread.",
    "native_crash": "Symbolize the backtrace with ndk-stack or llvm-addr2line using the BuildId. Look for null, freed or out-of-bounds pointers.",
    "low_memory": "Background (cached) kills are normal. Foreground or visible kills mean real pressure: profile memory and check for leaks (Memory Profiler, LeakCanary).",
    "wakelock": "Always release wakelocks in a finally block, use acquire(timeout), and prefer WorkManager for background work.",
    "thermal": "Reduce sustained CPU/GPU load. Listen to PowerManager thermal status and degrade gracefully (lower FPS, pause heavy work).",
}

HEADER_KEYS = ("Build", "Build fingerprint", "Kernel", "Uptime", "Bugreport format version")


def device_info(report):
    info = {}
    for line in report.section("HEADER"):
        if line.startswith("== dumpstate:"):
            info["Captured"] = line.split(":", 1)[1].strip()
        elif ": " in line:
            key, value = line.split(": ", 1)
            if key.strip() in HEADER_KEYS:
                info[key.strip()] = value.strip().strip("'")
    if "Kernel" in info:
        info["Kernel"] = " ".join(info["Kernel"].split()[:3])
    return info


def verdict(counts):
    if counts["critical"]:
        return "critical", "Critical stability problems"
    if counts["high"]:
        return "high", "Needs attention"
    if counts["medium"] or counts["low"]:
        return "medium", "Minor issues"
    return "ok", "Healthy"


def render(report, findings, out_path):
    env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"), autoescape=True)
    counts = Counter(f.severity for f in findings)
    level, text = verdict(counts)

    html = env.get_template("report.html.j2").render(
        source=Path(report.source).name,
        generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
        device=device_info(report),
        findings=findings,
        counts={s: counts.get(s, 0) for s in ("critical", "high", "medium", "low")},
        verdict_level=level,
        verdict_text=text,
        kind_label=KIND_LABEL,
        hints=HINTS,
    )
    Path(out_path).write_text(html, encoding="utf-8")
    return Path(out_path)