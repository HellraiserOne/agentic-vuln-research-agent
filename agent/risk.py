"""Step 2 - transparent risk scoring. Priority is decided by code, never by the LLM."""
from .scanner import _version_key

CRITICALITY = {"critical": 10, "high": 7, "medium": 4, "low": 1}
SLA_DAYS = {"P1": 2, "P2": 7, "P3": 30, "P4": 90}


def score(finding, app):
    """Return 0-100: severity 40 + exploitation 35 + business context 25."""
    cvss = finding["cvss"] if finding["cvss"] is not None else 5.0
    severity = cvss * 4
    exploitation = 35 if finding["kev"] else min(finding["epss"], 1.0) * 35
    context = CRITICALITY.get(app["criticality"], 4) * 1.5 + (10 if app.get("internet_facing") else 0)
    return round(severity + exploitation + context)


def priority(finding):
    s = finding["score"]
    if finding["kev"] or s >= 75:
        return "P1"
    if s >= 55:
        return "P2"
    if s >= 35:
        return "P3"
    return "P4"


def enrich(findings, app, kev, epss):
    for f in findings:
        hit = next((kev[c] for c in f["cves"] if c in kev), None)
        f["kev"] = hit is not None
        f["ransomware"] = bool(hit) and hit.get("knownRansomwareCampaignUse") == "Known"
        f["epss"] = max((epss.get(c, 0.0) for c in f["cves"]), default=0.0)
        f["score"] = score(f, app)
        f["priority"] = priority(f)
        f["sla_days"] = SLA_DAYS[f["priority"]]
    findings.sort(key=lambda f: (f["priority"], -f["score"], f["id"]))
    return findings


def upgrade_plan(findings):
    """Per package, the lowest version that fixes every finding that has a fix."""
    plan = {}
    for f in findings:
        item = plan.setdefault(f["package"], {"installed": f["version"], "upgrade_to": None, "no_fix": []})
        installed = _version_key(f["version"])
        newer = [v for v in f["fixed"] if _version_key(v) > installed]  # sorted ascending
        if not newer:
            item["no_fix"].append(f["id"])
            continue
        # Stay on the installed major version when a fix exists there.
        same_major = [v for v in newer if _version_key(v)[0] == installed[0]]
        needed = (same_major or newer)[0]
        if not item["upgrade_to"] or _version_key(needed) > _version_key(item["upgrade_to"]):
            item["upgrade_to"] = needed
    return plan
