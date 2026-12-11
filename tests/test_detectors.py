from pathlib import Path
from buglens.loader import BugReport
from buglens.detectors import crash, anr, tombstone, lmk, wakelock, thermal


def make(system_log=(), services=None, extra=None, sections=None):
    r = BugReport(source=Path("synthetic.txt"))
    r.sections["SYSTEM LOG"] = list(system_log)
    r.sections.update(sections or {})
    r.services.update(services or {})
    r.extra_files.update(extra or {})
    return r


CRASH = [
    "12-11 04:45:00.817 10209 14563 14563 E AndroidRuntime: FATAL EXCEPTION: main",
    "12-11 04:45:00.817 10209 14563 14563 E AndroidRuntime: Process: com.demo.app, PID: 14563",
    "12-11 04:45:00.817 10209 14563 14563 E AndroidRuntime: java.lang.IllegalStateException: checkout failed",
    "12-11 04:45:00.817 10209 14563 14563 E AndroidRuntime:     at com.demo.app.Cart.checkout(Cart.kt:42)",
    "12-11 04:45:00.817 10209 14563 14563 E AndroidRuntime: Caused by: java.lang.NullPointerException",
]


def lmk_line(time, proc, adj, rss_kb):
    return (f"12-11 {time}  lmkd   178   178 I lowmemorykiller: Kill '{proc}' (1234), uid 10209, "
            f"oom_score_adj {adj} to free {rss_kb}kB rss, 1000kB swap; reason: low watermark is breached")


def wl(time, uid, pkg, action, tag):
    flags = " (partial)" if action == "ACQ" else ""
    return f"  12-11 {time} - {uid} ({pkg}) - {action} {tag}{flags}"


# ---------- crash ----------
def test_crash_detected_with_root_cause():
    f = crash.detect(make(CRASH))
    assert len(f) == 1
    assert f[0].package == "com.demo.app"
    assert f[0].severity == "critical"
    assert "NullPointerException" in f[0].summary


def test_repeated_crashes_are_grouped():
    second = [l.replace("14563", "14700").replace("04:45:00", "04:45:31") for l in CRASH]
    f = crash.detect(make(CRASH + second))
    assert len(f) == 1
    assert "(x2)" in f[0].title


# ---------- ANR ----------
def test_anr_with_main_thread_stack():
    log = [
        "12-11 04:46:00.000  1000   627 10621 E ActivityManager: ANR in com.demo.app (com.demo.app/.MainActivity)",
        "12-11 04:46:00.000  1000   627 10621 E ActivityManager: PID: 14600",
        "12-11 04:46:00.000  1000   627 10621 E ActivityManager: Reason: Input dispatching timed out "
        "(x is not responding. Waited 5006ms for MotionEvent(deviceId=-1))",
    ]
    trace = ('----- pid 14600 at 2026-12-11 04:46:00 -----\nCmd line: com.demo.app\n\n'
             '"main" prio=5 tid=1 Sleeping\n'
             '  at java.lang.Thread.sleep(Native method)\n'
             '  at com.demo.app.MainActivity.onClick(MainActivity.kt:30)\n\n')
    f = anr.detect(make(log, extra={"FS/data/anr/anr_1": trace}))
    assert len(f) == 1
    assert f[0].summary.endswith("Waited 5006ms")
    assert "Thread.sleep" in "\n".join(f[0].evidence)


# ---------- native crash ----------
TOMBSTONE = """Timestamp: 2026-12-11 04:45:40.000+0530
Cmdline: com.demo.app
pid: 1, tid: 1, name: demo  >>> com.demo.app <<<
{signal}

backtrace:
      #00 pc 0000000000001000  /data/app/lib/x86_64/libapp.so (Java_crashNative+10)
      #01 pc 0000000000002000  /apex/com.android.art/lib64/libart.so
"""


def test_real_segfault():
    t = TOMBSTONE.format(signal="signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0")
    f = tombstone.detect(make(extra={"FS/data/tombstones/tombstone_00": t}))
    assert len(f) == 1
    assert "SEGV_MAPERR" in f[0].summary
    assert "kill" not in f[0].summary
    assert any("Java_crashNative" in e for e in f[0].evidence)


def test_killed_by_signal_is_flagged():
    t = TOMBSTONE.format(signal="signal 11 (SIGSEGV), code 0 (SI_USER from pid 99, uid 0), fault addr --------")
    f = tombstone.detect(make(extra={"FS/data/tombstones/tombstone_00": t}))
    assert "kill" in f[0].summary


# ---------- low memory ----------
def test_foreground_kill_is_high():
    f = lmk.detect(make([lmk_line("04:46:39.378", "com.demo.app", 0, 1245948)]))
    assert f[0].severity == "high"
    assert "com.demo.app" in f[0].summary


def test_few_background_kills_are_low():
    log = [lmk_line("04:46:39.378", "com.a", 999, 1000), lmk_line("04:46:39.500", "com.b", 999, 2000)]
    assert lmk.detect(make(log))[0].severity == "low"


# ---------- wakelock ----------
def test_wakelock_leak_released_by_process_death():
    power_log = [wl("04:46:17.387", 10209, "com.demo.app", "ACQ", "Demo:Leaky"),
                 wl("04:46:39.473", 10209, "com.demo.app", "REL", "Demo:Leaky")]
    log = [lmk_line("04:46:39.378", "com.demo.app", 700, 1245948)]
    f = wakelock.detect(make(log, sections={"DUMPSYS": power_log}))
    assert [x.title for x in f] == ["Leaked wakelock: Demo:Leaky"]


def test_short_wakelock_is_ignored():
    power_log = [wl("04:00:00.000", 1001, "com.phone", "ACQ", "RILJ_ACK_WL"),
                 wl("04:00:00.200", 1001, "com.phone", "REL", "RILJ_ACK_WL")]
    assert wakelock.detect(make(sections={"DUMPSYS": power_log})) == []


def test_clock_gap_is_not_reported_as_leak():
    power_log = []
    for i, tag in enumerate(["A_WL", "B_WL", "C_WL"]):
        power_log.append(wl(f"01:27:36.48{i}", 1000 + i, "sys", "ACQ", tag))
        power_log.append(wl(f"03:36:05.0{i}0", 1000 + i, "sys", "REL", tag))
    f = wakelock.detect(make(sections={"DUMPSYS": power_log}))
    assert [x.kind for x in f] == ["clock_gap"]


# ---------- thermal ----------
def test_thermal_critical():
    f = thermal.detect(make(services={"thermalservice": ["Thermal Status: 4", "IsStatusOverride: false"]}))
    assert f[0].severity == "critical"
    assert "CRITICAL" in f[0].title


def test_thermal_normal_is_silent():
    assert thermal.detect(make(services={"thermalservice": ["Thermal Status: 0"]})) == []