"""Build the static GitHub Pages demo into docs/.

    python3 tools/build_pages.py

Runs the real audit engine against both synthetic twins and embeds the
reports (plus SARIF) into a copy of web/index.html. The hosted page is
therefore interactive and honest: twin results are genuine engine output
generated at build time, the live network strip is fetched live from the
public Taoswap API, and no real endpoint is ever audited from the page.
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bastion.core import demo_targets, run_audit, to_sarif  # noqa: E402

MARKER = "/*__BASTION_STATIC__*/null"


def main() -> int:
    reports, sarif = {}, {}
    for name, target in demo_targets().items():
        report = run_audit(target)
        reports[name] = report.to_dict()
        sarif[name] = to_sarif(report)
        passed = reports[name]["summary"]["passed"]
        print(f"{name}: {report.score}/100 grade {report.grade} "
              f"({passed}/{len(report.findings)} held)")

    static = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "reports": reports,
        "sarif": sarif,
    }
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    if MARKER not in html:
        print("error: static marker not found in web/index.html", file=sys.stderr)
        return 1
    html = html.replace(MARKER, json.dumps(static), 1)

    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    (docs / "index.html").write_text(html, encoding="utf-8")
    (docs / ".nojekyll").write_text("", encoding="utf-8")
    print(f"wrote {docs / 'index.html'} ({len(html)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
