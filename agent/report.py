"""Turn results into the text that owners receive."""
import hashlib
import re

from . import risk

MAX_ROWS = 30


def clean(text):
    """Stop advisory or LLM text from pinging people or breaking tables."""
    return re.sub(r"@(?=\w)", "@\u200b", str(text)).replace("|", "/").replace("\n", " ").replace("<", "&lt;")


def fingerprint(findings):
    """Changes only when the set of findings or a priority changes, so owners are not spammed."""
    key = "v2," + ",".join(sorted(f"{f['package']}:{f['id']}:{f['priority']}" for f in findings))
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def title(app, findings):
    p1 = sum(f["priority"] == "P1" for f in findings)
    return f"[Security] {app['name']}: {len(findings)} vulnerabilities ({p1} P1)"


def render(app, findings, assessment):
    lines = [
        f"## Security risk report: {app['name']}",
        f"**Owner:** @{app['owner']} | **Criticality:** {app['criticality']} | "
        f"**Internet facing:** {'yes' if app.get('internet_facing') else 'no'}",
        "", clean(assessment["summary"]), "",
        "| Priority | Score | Vulnerability | Package | CVSS | EPSS | Actively exploited | Fixed in | Fix within |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for f in findings[:MAX_ROWS]:
        lines.append("| {p} | {s} | [{i}](https://osv.dev/vulnerability/{l}) | {pkg} {v} | {c} | {e:.0%} | {k} | {fx} | {d} days |".format(
            p=f["priority"], s=f["score"], i=f["id"], l=f["aliases"][0] if not f["cves"] else
            next((a for a in f["aliases"] if a.startswith("GHSA")), f["id"]),
            pkg=clean(f["package"]), v=clean(f["version"]), c=f["cvss"] if f["cvss"] is not None else "n/a",
            e=f["epss"], k="**YES**" if f["kev"] else "no",
            fx=clean(", ".join(f["fixed"]) or "no fix published"), d=f["sla_days"]))
    if len(findings) > MAX_ROWS:
        lines.append(f"\n_{len(findings) - MAX_ROWS} lower-ranked findings are not shown._")
    if findings:
        lines += ["", "### Upgrade plan", "Calculated from all findings, not only the ones researched.", ""]
        for package, item in risk.upgrade_plan(findings).items():
            target = f"upgrade to **{clean(item['upgrade_to'])}** or later" if item["upgrade_to"] else "no fixed version"
            gap = f" (no fix published for: {clean(', '.join(item['no_fix']))})" if item["no_fix"] else ""
            lines.append(f"- {clean(package)} {clean(item['installed'])}: {target}{gap}")
    if assessment["findings"]:
        lines += ["", "### Agent research notes"]
        for fid, note in assessment["findings"].items():
            lines += [f"**{fid}**", f"- Impact: {clean(note['impact'])}",
                      f"- Remediation: {clean(note['remediation'])}"]
    lines += ["", f"_Analysis mode: {assessment['mode']}. Priorities are calculated by fixed rules. "
                  "Check AI-written notes against the linked advisory before acting._"]
    if assessment["trace"]:
        lines.append(f"_Agent tool calls: {', '.join(assessment['trace'])}_")
    return "\n".join(lines)
