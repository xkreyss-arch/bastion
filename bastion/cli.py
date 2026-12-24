"""Bastion CLI.

  bastion audit --target vulnerable|hardened|both   # in-process demo twins
  bastion audit-url https://staging.example --receiver <service-hotkey-ss58>
      --i-own-this-endpoint [--confirm-host staging.example]
  bastion twin --mode vulnerable|hardened [--port 8791]  # localhost HTTP twin
"""
import argparse
import json
import sys
from urllib.parse import urlparse

from .core import demo_targets, run_audit, to_markdown, to_sarif

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _emit(reports, fmt):
    if fmt == "json":
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    elif fmt == "sarif":
        print(json.dumps(to_sarif(reports[0]), indent=2))
    elif fmt == "md":
        print("\n".join(to_markdown(r) for r in reports))
    else:
        for r in reports:
            print(f"\n== {r.target}: {r.score}/100 (grade {r.grade}) "
                  f"in {r.duration_ms:.1f} ms ==")
            for f in r.findings:
                mark = "PASS" if f.passed else "FAIL"
                print(f"[{mark}] ({f.severity:8s}) {f.title} — {f.evidence}")


def _gate(reports, fail_on, min_score) -> int:
    failed = False
    if fail_on:
        threshold = SEVERITY_ORDER[fail_on]
        bad = [f for r in reports for f in r.findings
               if not f.passed and SEVERITY_ORDER[f.severity] >= threshold]
        if bad:
            print(f"\nCI gate: {len(bad)} finding(s) at/above '{fail_on}'",
                  file=sys.stderr)
            failed = True
    if min_score is not None:
        low = [r for r in reports if r.score < min_score]
        if low:
            print(f"\nCI gate: score below {min_score}: "
                  + ", ".join(f"{r.target}={r.score}" for r in low),
                  file=sys.stderr)
            failed = True
    return 1 if failed else 0


def _add_report_args(parser):
    parser.add_argument("--format", choices=["text", "json", "sarif", "md"],
                        default="text")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                        help="exit 1 if any failed check is at/above this severity")
    parser.add_argument("--min-score", type=int, default=None,
                        help="exit 1 if the audit score is below this (0-100)")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bastion", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="audit the in-process demo twins")
    audit.add_argument("--target", choices=["vulnerable", "hardened", "both"],
                       default="both")
    _add_report_args(audit)

    url = sub.add_parser(
        "audit-url",
        help="audit YOUR OWN endpoint over real HTTP (ownership-confirmed)")
    url.add_argument("base_url", help="e.g. http://127.0.0.1:8791 or https://staging.example")
    url.add_argument("--receiver", required=True,
                     help="your service hotkey ss58 (btauth/1 receiver)")
    url.add_argument("--path", default="/generate",
                     help="signed route to probe (default /generate)")
    url.add_argument("--i-own-this-endpoint", action="store_true",
                     help="attest you own this endpoint and authorize the probes")
    url.add_argument("--confirm-host", default=None,
                     help="non-interactive host confirmation (for CI); "
                          "otherwise you will be prompted to type the host")
    url.add_argument("--timeout", type=float, default=5.0,
                     help="per-request timeout seconds (max 10)")
    _add_report_args(url)

    twin = sub.add_parser("twin", help="serve a demo twin as a localhost HTTP server")
    twin.add_argument("--mode", choices=["vulnerable", "hardened"], required=True)
    twin.add_argument("--port", type=int, default=8791)

    args = parser.parse_args(argv)

    if args.command == "twin":
        from .http_target import twin_server
        server, state = twin_server(args.mode == "hardened", port=args.port)
        print(f"Bastion {args.mode} twin on http://127.0.0.1:{args.port} "
              f"receiver={state.receiver_ss58} (Ctrl-C to stop)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0

    if args.command == "audit-url":
        from .btauth import TestIdentity
        from .http_target import OwnershipNotConfirmed, audit_url
        host = urlparse(args.base_url).hostname or ""
        confirm = args.confirm_host
        if args.i_own_this_endpoint and confirm is None:
            print(f"You are about to run bounded security probes against "
                  f"{args.base_url}.", file=sys.stderr)
            try:
                typed = input(f"Type the host ({host}) to confirm you own "
                              f"this endpoint: ").strip()
            except EOFError:
                typed = ""
            confirm = typed or None
        identity = TestIdentity.ephemeral()
        print(f"Bastion test hotkey (trust this on staging, remove after): "
              f"{identity.ss58}", file=sys.stderr)
        try:
            report = audit_url(
                args.base_url, receiver_ss58=args.receiver,
                i_own_this_endpoint=args.i_own_this_endpoint,
                confirm_host=confirm, identity=identity, path=args.path,
                timeout=args.timeout)
        except (OwnershipNotConfirmed, ValueError) as e:
            print(f"refused: {e}", file=sys.stderr)
            return 2
        _emit([report], args.format)
        return _gate([report], args.fail_on, args.min_score)

    targets = demo_targets()
    names = list(targets) if args.target == "both" else [args.target]
    reports = [run_audit(targets[n]) for n in names]
    _emit(reports, args.format)
    return _gate(reports, args.fail_on, args.min_score)


if __name__ == "__main__":
    raise SystemExit(main())
