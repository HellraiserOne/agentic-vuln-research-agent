"""Orchestrator: scan -> enrich -> score -> research -> notify -> report."""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import feeds, notify, report, research_agent, risk, scanner


def run(inventory="inventory/apps.yaml", out="reports", dry_run=False):
    apps = yaml.safe_load(Path(inventory).read_text())["applications"]
    kev = feeds.load_kev()
    scans, failed = [], []
    for app in apps:
        try:
            deps, findings = scanner.scan_application(app)
            scans.append((app, deps, findings))
        except Exception as err:  # keep scanning the other applications
            print(f"ERROR scanning {app['name']}: {err}")
            failed.append(app["name"])
    epss = feeds.load_epss(c for _, _, fs in scans for f in fs for c in f["cves"])

    rows, sections = [], []
    for app, deps, findings in scans:
        risk.enrich(findings, app, kev, epss)
        assessment = research_agent.assess(app, findings, kev, os.getenv("GEMINI_API_KEY", "").strip())
        body = report.render(app, findings, assessment)
        try:
            status = notify.notify(app, findings, body, dry_run)
        except Exception as err:
            print(f"ERROR notifying owner of {app['name']}: {err}")
            status = "FAILED"
            failed.append(app["name"])
        counts = {p: sum(f["priority"] == p for f in findings) for p in risk.SLA_DAYS}
        rows.append({"app": app["name"], "dependencies": len(deps), "findings": len(findings),
                     **counts, "kev": sum(f["kev"] for f in findings),
                     "mode": assessment["mode"], "notification": status})
        sections.append(body)
        print(json.dumps(rows[-1]))

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    table = ["# Latest scan", f"Run at {stamp}", "",
             "| Application | Dependencies | Findings | P1 | P2 | P3 | P4 | KEV | Notification |",
             "|---|---|---|---|---|---|---|---|---|"]
    table += [f"| {r['app']} | {r['dependencies']} | {r['findings']} | {r['P1']} | {r['P2']} | "
              f"{r['P3']} | {r['P4']} | {r['kev']} | {r['notification']} |" for r in rows]
    if failed:
        table.append(f"\n**Incomplete run. Failed for:** {', '.join(failed)}")
    out = Path(out)
    out.mkdir(exist_ok=True)
    # No pings from the saved report: only issues should notify people.
    full = "\n".join(table) + "\n\n---\n\n" + "\n\n---\n\n".join(sections)
    (out / "latest.md").write_text(full.replace("**Owner:** @", "**Owner:** "), encoding="utf-8")
    (out / "latest.json").write_text(json.dumps({"run_at": stamp, "applications": rows}, indent=2))
    if os.getenv("GITHUB_STEP_SUMMARY"):
        Path(os.environ["GITHUB_STEP_SUMMARY"]).write_text("\n".join(table), encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="scan and report without notifying")
    sys.exit(run(dry_run=parser.parse_args().dry_run))
