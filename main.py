import argparse
import time
import webbrowser
from collections import Counter
from buglens.loader import load
from buglens.detectors import ALL
from buglens.findings import SEVERITY_ORDER
from buglens.report import render


def main():
    ap = argparse.ArgumentParser(description="BugLens - Android bug report analyzer")
    ap.add_argument("bugreport", help="bugreport .zip or .txt")
    ap.add_argument("-o", "--output", default="buglens_report.html", help="output HTML file")
    ap.add_argument("--no-open", action="store_true", help="don't open the report in a browser")
    args = ap.parse_args()

    t = time.time()
    report = load(args.bugreport)
    findings = []
    for detect in ALL:
        findings += detect(report)
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 9))

    counts = Counter(f.severity for f in findings)
    print(f"Analyzed in {time.time() - t:.1f}s -> {len(findings)} finding(s): "
          + ", ".join(f"{counts[s]} {s}" for s in SEVERITY_ORDER if counts[s]))
    for f in findings:
        print(f"  [{f.severity.upper():8}] {f.title}")

    out = render(report, findings, args.output)
    print(f"\nReport written to {out.resolve()}")
    if not args.no_open:
        webbrowser.open(out.resolve().as_uri())


if __name__ == "__main__":
    main()