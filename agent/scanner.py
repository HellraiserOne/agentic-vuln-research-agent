"""Step 1 - discover dependencies and match them against the OSV vulnerability database."""
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from cvss import CVSS2, CVSS3, CVSS4

from . import feeds


def parse_manifest(name, text):
    """Return [(ecosystem, package, version)] for pinned dependencies."""
    deps = []
    if name.endswith(".txt"):
        for line in text.splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)", line)
            if m:
                deps.append(("PyPI", m.group(1).lower(), m.group(2)))
    elif name.endswith("package.json"):
        for pkg, ver in json.loads(text).get("dependencies", {}).items():
            # Only exact versions: a range does not tell us what is installed.
            if re.match(r"^\d+\.\d+\.\d+", ver):
                deps.append(("npm", pkg, ver))
    elif name.endswith("pom.xml"):
        root = ET.fromstring(text)
        ns = {"m": "http://maven.apache.org/POM/4.0.0"}
        for d in root.findall(".//m:dependency", ns):
            group = d.findtext("m:groupId", "", ns)
            artifact = d.findtext("m:artifactId", "", ns)
            version = d.findtext("m:version", "", ns)
            if version and not version.startswith("$"):
                deps.append(("Maven", f"{group}:{artifact}", version))
    else:
        raise ValueError(f"Unsupported manifest type: {name}")
    return deps


def load_manifest(location):
    if location.startswith("https://"):
        return feeds.get_text(location)
    return Path(location).read_text(encoding="utf-8")


def cvss_score(record):
    """Highest CVSS base score in an OSV record, or None."""
    scores = []
    for sev in record.get("severity", []):
        cls = {"CVSS_V2": CVSS2, "CVSS_V3": CVSS3, "CVSS_V4": CVSS4}.get(sev.get("type"))
        if cls:
            try:
                parsed = cls(sev["score"])
                scores.append(float(parsed.base_score))
            except Exception:  # malformed vector in the source data
                pass
    if scores:
        return max(scores)
    label = str(record.get("database_specific", {}).get("severity", "")).upper()
    return {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 2.5}.get(label)


def fixed_versions(record, ecosystem, package):
    out = set()
    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != ecosystem or pkg.get("name", "").lower() != package.lower():
            continue
        for rng in affected.get("ranges", []):
            if rng.get("type") == "GIT":
                continue
            out.update(e["fixed"] for e in rng.get("events", []) if "fixed" in e)
    return sorted(out, key=_version_key)


def _version_key(v):
    return [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.\-+]", v)]


def merge_records(records, ecosystem, package, version):
    """OSV often lists one flaw twice (GHSA and PYSEC). Merge records that share an ID."""
    groups = []
    for rec in records:
        if rec.get("withdrawn"):
            continue
        ids = {rec["id"], *rec.get("aliases", [])}
        overlapping = [g for g in groups if g["ids"] & ids]
        group = {"ids": ids, "records": [rec]}
        for g in overlapping:
            group["ids"] |= g["ids"]
            group["records"] += g["records"]
            groups.remove(g)
        groups.append(group)

    findings = []
    for g in groups:
        cves = sorted(i for i in g["ids"] if i.startswith("CVE-"))
        scores = [s for s in (cvss_score(r) for r in g["records"]) if s is not None]
        fixes = {f for r in g["records"] for f in fixed_versions(r, ecosystem, package)}
        summary = next((r["summary"] for r in g["records"] if r.get("summary")), None)
        details = next((r["details"] for r in g["records"] if r.get("details")), "")
        findings.append({
            "id": cves[0] if cves else sorted(g["ids"])[0],
            "cves": cves,
            "aliases": sorted(g["ids"]),
            "package": package,
            "version": version,
            "ecosystem": ecosystem,
            "summary": summary or details[:160] or "No summary published",
            "details": details[:1500],
            "cvss": max(scores) if scores else None,
            "fixed": sorted(fixes, key=_version_key),
        })
    return findings


def scan_application(app):
    deps = parse_manifest(app["manifest"], load_manifest(app["manifest"]))
    findings = []
    for ecosystem, package, version in deps:
        records = feeds.osv_query(ecosystem, package, version)
        findings += merge_records(records, ecosystem, package, version)
    return deps, findings
