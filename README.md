# BugLens – Android Bug Report Analyzer
![tests](https://github.com/ayaan0730/BugLens/actions/workflows/tests.yml/badge.svg)
BugLens reads a full Android bug report (`adb bugreport`, about 60 MB of logs) and turns it into a
**one-page HTML diagnosis** in about 1.5 seconds. It finds app crashes, ANRs, native crashes
(tombstones), wakelock battery drain, low-memory kills and thermal throttling, and it links every
finding to the exact log lines behind it.

It also ships as an **on-device Android app** that runs the same diagnosis on the phone itself
(DropBoxManager + ApplicationExitInfo), with a plain-language mode for non-technical users.

![HTML report](docs/report.png)

## What it detects

| Problem | Source in the bug report | Smart handling |
|---|---|---|
| App crash | `AndroidRuntime: FATAL EXCEPTION` | Extracts the root cause (`Caused by:`), groups repeated crashes |
| ANR | `ActivityManager: ANR in` + `/data/anr` traces | Attaches the main-thread stack, trims the noisy event dump |
| Native crash | `/data/tombstones` | Tells a real fault (`SEGV_MAPERR`) apart from a `kill` signal (`SI_USER`) |
| Low-memory kills | `lowmemorykiller` (lmkd) | Background kills = minor, foreground kills = high, names the biggest memory user |
| Battery drain | Wakeup sources + power wake lock log | Detects **leaks** (wakelock released only because the process died); filters system noise |
| Thermal throttling | `dumpsys thermalservice` | Maps status 0–6 to severity, flags test overrides |
| Clock gaps | Wake lock log | Recognises device suspend / clock jumps so they are not reported as leaks |

## Quick start

```bash
pip install -r requirements.txt
adb bugreport my_report.zip
python main.py my_report.zip              # writes buglens_report.html and opens it
python main.py my_report.zip -o out.html --no-open
```

A sample output is in [`docs/sample_report.html`](docs/sample_report.html).

## How it works

```
bugreport.zip
   │
   ▼
loader.py ── splits the 60 MB text into sections ("SYSTEM LOG", "EVENT LOG", ...)
   │         and dumpsys services ("batterystats", "power", ...), and collects
   │         tombstone + ANR trace files from the zip
   ▼
detectors/ ── crash · anr · tombstone · lmk · wakelock · thermal
   │          each returns Finding(kind, severity, title, summary, evidence)
   ▼
report.py ── Jinja2 → one-page HTML: verdict, severity counts, device info,
              one card per finding with evidence and "what to check"
```

## Validation

Every detector was validated against **real faults injected on an Android 15 emulator**:

- **ADB injection:** `am crash`, `kill -SEGV`, `kill -STOP` + input (ANR), a kernel wakelock via
  `/sys/power/wake_lock`, a forced thermal status, and memory pressure.
- **Test app** (`android/`, Kotlin + C++/JNI) with buttons that trigger a Java crash with a cause
  chain, a main-thread ANR, a real null-pointer SIGSEGV in native code, a leaked partial wakelock,
  and a native memory hog.

```bash
python -m pytest -v      # 17 tests: 12 unit tests on synthetic logs + 5 on real bug reports
```

Real-report tests skip automatically when `samples/` is not present.

## On-device app

<img src="docs/app.png" width="300">

The `android/` app runs the diagnosis directly on the phone, without a laptop:

- **DropBoxManager**: app crashes, ANRs and native crashes
- **ApplicationExitInfo**: low-memory kills, with process importance and RSS
- **PowerManager**: live thermal status
- **Plain-language mode**: "Settings froze", "Your phone is too hot", with advice for normal users
  and the technical evidence one tap away

These APIs need developer-level permissions, granted via ADB:

```bash
adb shell pm grant com.buglens.app android.permission.READ_DROPBOX_DATA
adb shell pm grant com.buglens.app android.permission.DUMP
adb shell appops set com.buglens.app GET_USAGE_STATS allow
```

(On Android 13+, DropBox needs `READ_DROPBOX_DATA`; `READ_LOGS` alone is no longer enough.)
## Try the app on your phone

**[Download BugLens.apk](https://github.com/ayaan0730/BugLens/releases/latest)** (Android 10+)

### 1. Install
1. Download `BugLens.apk` on your phone and open it.
2. Allow **Install unknown apps** for your browser or file manager when asked.
3. If Google Play Protect warns you, tap **More details → Install anyway**
   (it warns about every app that isn't from the Play Store).

The fault-injection buttons and the thermal check work immediately.

### 2. Unlock full diagnosis (one time, no laptop needed)
Reading *other* apps' crashes needs developer permissions that Android only lets ADB grant.
On Android 11+ the phone can do this itself:

1. **Settings → About phone →** tap **Build number** 7 times to enable Developer options.
2. Install **[Shizuku](https://play.google.com/store/apps/details?id=moe.shizuku.privileged.api)**,
   open it, and choose **Start via Wireless debugging**. Follow its pairing steps
   (Developer options → Wireless debugging → Pair device with pairing code).
3. Install **aShell** (a terminal for Shizuku) and run:
   ```
   pm grant com.buglens.app android.permission.READ_DROPBOX_DATA
   pm grant com.buglens.app android.permission.DUMP
   appops set com.buglens.app GET_USAGE_STATS allow
   ```
4. Open BugLens → **Diagnose this device**.

The permissions stay until you uninstall BugLens. You can turn off Wireless debugging
and remove Shizuku afterwards.

**With a laptop instead:** connect over USB (or `adb pair` / `adb connect` for wireless) and run the
same three commands with `adb shell` in front.

> **Privacy:** BugLens works fully offline. It has no internet permission and never uploads anything.

BugLens focuses on a different part of the problem: **automatic diagnosis**, meaning severity, root cause, and
filtering false alarms (kill-induced signals, clock gaps, system wakelocks), plus an **on-device** mode with
plain-language explanations.
## Project structure

```
buglens/
  loader.py         bug report → sections, services, extra files
  logcat.py         logcat line parser
  findings.py       Finding dataclass + severity order
  detectors/        crash, anr, tombstone, lmk, wakelock, thermal
  report.py         HTML rendering
  templates/        Jinja2 template
tests/              pytest suite
android/            Kotlin app: fault injector + on-device diagnosis
main.py             CLI
```

## Limitations

- Wakelock history isn't readable by normal apps, so the battery check runs only in the Python tool.
- Tested on Android 15 (API 35). Log formats differ slightly between versions and vendors.
- Severity rules are heuristics and don't replace reading the evidence.

## Tech

Python · Jinja2 · HTML/CSS · pytest · ADB · Android Emulator · Kotlin · C++/JNI · Linux