"""Bastion CLI: bastion audit --target vulnerable|hardened|both"""
import argparse
import json
import sys

from .core import demo_targets, run_audit, to_markdown, to_sarif

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bastion", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="run the endpoint security audit")
    audit.add_argument("--target", choices=["vulnerable", "hardened", "both"],
                       default="both")
    audit.add_argument("--format", choices=["text", "json", "sarif", "md"],
                       default="text")
    audit.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                       help="exit 1 if any failed check is at/above this severity (CI gate)")
    args = parser.parse_args(argv)

    targets = demo_targets()
    names = list(targets) if args.target == "both" else [args.target]
    reports = [run_audit(targets[n]) for n in names]

    if args.format == "json":
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(reports[0]), indent=2))
    elif args.format == "md":
        print("\n".join(to_markdown(r) for r in reports))
    else:
        for r in reports:
            print(f"\n== {r.target}: {r.score}/100 (grade {r.grade}) "
                  f"in {r.duration_ms:.1f} ms ==")
            for f in r.findings:
                mark = "PASS" if f.passed else "FAIL"
                print(f"[{mark}] ({f.severity:8s}) {f.title} — {f.evidence}")

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        bad = [f for r in reports for f in r.findings
               if not f.passed and SEVERITY_ORDER[f.severity] >= threshold]
        if bad:
            print(f"\nCI gate: {len(bad)} finding(s) at/above '{args.fail_on}'",
                  file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
