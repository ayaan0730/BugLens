from pathlib import Path
import pytest
from buglens.loader import load
from buglens.detectors import ALL

SAMPLES = Path(__file__).parent.parent / "samples"

EXPECTED = {
    "faults_report.zip": {"crash", "anr", "native_crash"},
    "stress_report.zip": {"crash", "anr", "native_crash", "thermal", "low_memory", "wakelock"},
    "app_report.zip":    {"crash", "anr", "native_crash", "low_memory", "wakelock"},
}


def run(name):
    path = SAMPLES / name
    if not path.exists():
        pytest.skip(f"{name} not available (samples/ is not in git)")
    report = load(path)
    return [f for detect in ALL for f in detect(report)]


@pytest.mark.parametrize("name,kinds", EXPECTED.items())
def test_all_injected_faults_found(name, kinds):
    found = {f.kind for f in run(name)}
    assert kinds <= found, f"missing: {kinds - found}"


def test_test_app_wakelock_leak_found():
    titles = [f.title for f in run("app_report.zip")]
    assert "Leaked wakelock: BugLens:LeakyWakelock" in titles


def test_no_high_severity_wakelock_false_alarms():
    for name in EXPECTED:
        bad = [f.title for f in run(name) if f.kind == "wakelock" and f.severity in ("high", "critical")]
        assert bad == [], f"{name}: {bad}"