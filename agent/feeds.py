"""Public threat-intelligence sources (all free, no API key)."""
import requests

OSV_QUERY = "https://api.osv.dev/v1/query"
EPSS = "https://api.first.org/data/v1/epss"
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # CISA's own GitHub mirror, used if the main site refuses the request.
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
TIMEOUT = 30


def get_text(url):
    r = requests.get(url, timeout=TIMEOUT)
    r.raise_for_status()
    return r.text


def osv_query(ecosystem, package, version):
    body = {"version": version, "package": {"name": package, "ecosystem": ecosystem}}
    vulns = []
    while True:
        r = requests.post(OSV_QUERY, json=body, timeout=TIMEOUT)
        r.raise_for_status()
        data = r.json()
        vulns += data.get("vulns", [])
        if not data.get("next_page_token"):
            return vulns
        body["page_token"] = data["next_page_token"]


def load_kev():
    """CISA Known Exploited Vulnerabilities, keyed by CVE ID."""
    for url in KEV_URLS:
        try:
            r = requests.get(url, timeout=TIMEOUT)
            r.raise_for_status()
            return {v["cveID"]: v for v in r.json()["vulnerabilities"]}
        except (requests.RequestException, ValueError, KeyError) as err:
            print(f"warning: KEV source failed ({url}): {err}")
    raise RuntimeError("Could not load the CISA KEV catalog; refusing to rank risk without it")


def load_epss(cves):
    """Probability (0-1) of exploitation in the next 30 days, per CVE."""
    scores = {}
    cves = sorted(set(cves))
    for i in range(0, len(cves), 80):
        try:
            r = requests.get(EPSS, params={"cve": ",".join(cves[i:i + 80])}, timeout=TIMEOUT)
            r.raise_for_status()
            scores.update({d["cve"]: float(d["epss"]) for d in r.json().get("data", [])})
        except (requests.RequestException, ValueError, KeyError) as err:
            print(f"warning: EPSS lookup failed: {err}")
    return scores
