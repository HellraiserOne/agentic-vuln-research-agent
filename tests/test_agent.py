"""Offline tests: no network, no API key."""
from agent import notify, report, research_agent, risk, scanner

APP = {"name": "demo", "owner": "someone", "criticality": "critical", "internet_facing": True}


def record(rid, aliases, **extra):
    return {"id": rid, "aliases": aliases, "summary": "Remote code execution",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "thing"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}], **extra}


def finding(**extra):
    base = scanner.merge_records([record("GHSA-aaaa", ["CVE-2000-0001"])], "PyPI", "thing", "1.0")[0]
    return {**base, **extra}


def enriched(kev=None, epss=None):
    return risk.enrich([finding()], APP, kev or {}, epss or {})


def test_parsers_read_pinned_versions_only():
    assert scanner.parse_manifest("requirements.txt", "Flask==1.0\nfoo>=2\n# x") == [("PyPI", "flask", "1.0")]
    assert scanner.parse_manifest("package.json", '{"dependencies":{"a":"1.2.3","b":"^1.0.0"}}') == [("npm", "a", "1.2.3")]
    with open("demo_apps/order-service/pom.xml") as fh:
        assert scanner.parse_manifest("pom.xml", fh.read()) == [("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")]


def test_duplicate_advisories_are_merged():
    records = [record("GHSA-aaaa", ["CVE-2000-0001"]), record("PYSEC-1", ["CVE-2000-0001"])]
    merged = scanner.merge_records(records, "PyPI", "thing", "1.0")
    assert len(merged) == 1
    assert merged[0]["id"] == "CVE-2000-0001" and merged[0]["cvss"] == 9.8 and merged[0]["fixed"] == ["2.0"]


def test_withdrawn_advisories_are_ignored():
    assert scanner.merge_records([record("X", [], withdrawn="2020-01-01")], "PyPI", "thing", "1.0") == []


def test_known_exploited_is_always_p1():
    low = {**APP, "criticality": "low", "internet_facing": False}
    f = risk.enrich([finding(cvss=2.0)], low, {"CVE-2000-0001": {}}, {})[0]
    assert f["priority"] == "P1" and f["sla_days"] == 2


def test_exploitation_raises_score():
    assert enriched(epss={"CVE-2000-0001": 0.9})[0]["score"] > enriched()[0]["score"]


def test_agent_calls_tools_and_rejects_invented_findings():
    def call(name, **args):
        return {"role": "model", "parts": [{"functionCall": {"name": name, "args": args}}]}
    replies = [call("get_advisory", finding_id="CVE-2000-0001"),
               call("submit_assessment", executive_summary="Fix now",
                    findings=[{"finding_id": "CVE-2000-0001", "impact": "i", "remediation": "r"},
                              {"finding_id": "CVE-1999-9999", "impact": "made up", "remediation": "-"}])]
    result = research_agent.assess(APP, enriched(), {}, "key", llm=lambda *a: replies.pop(0))
    assert list(result["findings"]) == ["CVE-2000-0001"]
    assert result["trace"] == ["get_advisory(CVE-2000-0001)", "submit_assessment()"]


def test_agent_cannot_submit_before_reading_the_advisory():
    def call(name, **args):
        return {"role": "model", "parts": [{"functionCall": {"name": name, "args": args}}]}
    submit = call("submit_assessment", executive_summary="s",
                  findings=[{"finding_id": "CVE-2000-0001", "impact": "i", "remediation": "r"}])
    replies = [submit, call("get_advisory", finding_id="CVE-2000-0001"), submit]
    result = research_agent.assess(APP, enriched(), {}, "key", llm=lambda *a: replies.pop(0))
    assert not replies and list(result["findings"]) == ["CVE-2000-0001"]


def test_upgrade_plan_covers_every_finding():
    findings = [finding(version="2.14.1", fixed=["2.12.2", "2.15.0"]),
                finding(version="2.14.1", fixed=["2.25.4"]),
                finding(version="2.14.1", fixed=["2.17.0", "3.0.0"])]
    assert risk.upgrade_plan(findings)["thing"]["upgrade_to"] == "2.25.4"


def test_runs_without_api_key():
    assert research_agent.assess(APP, enriched(), {})["mode"].startswith("rule-based")


def test_owner_is_notified_once_until_something_changes():
    issues, comments = [], []

    def api(method, path, **kw):
        if method == "GET":
            return issues
        if path == "/issues":
            issues.append({"number": 1, **kw["json"]})
        elif path.endswith("/comments"):
            comments.append(kw["json"])
        else:
            issues[0].update(kw["json"])
        return {}

    findings = enriched()
    assert notify.sync_issue(APP, findings, "body", api) == "created"
    assert notify.sync_issue(APP, findings, "body", api) == "unchanged"
    assert notify.sync_issue(APP, findings, "### Agent research notes", api) == "updated"
    assert notify.sync_issue(APP, findings, "body", api) == "unchanged"
    assert notify.sync_issue(APP, enriched(kev={"CVE-2000-0001": {}}, epss={}) + [finding(id="X", priority="P4")], "b", api) == "updated"
    assert notify.sync_issue(APP, [], "", api) == "closed"
    assert len(comments) == 3


def test_report_neutralises_mentions_from_untrusted_text():
    text = report.render(APP, enriched(), {"summary": "ping @everyone", "findings": {}, "mode": "x", "trace": []})
    assert "@everyone" not in text and "@someone" in text


def test_cvss_v4_vectors_are_scored():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert scanner.cvss_score({"severity": [{"type": "CVSS_V4", "score": vector}]}) == 9.3


def test_backup_model_is_used_when_the_first_one_fails():
    def llm(contents, key, force, model):
        if model == research_agent.MODELS[0]:
            raise research_agent.requests.Timeout("slow")
        args = {"executive_summary": "ok", "findings": []}
        return {"role": "model", "parts": [{"functionCall": {"name": "submit_assessment", "args": args}}]}
    result = research_agent.assess(APP, enriched(), {}, "key", llm=llm)
    assert result["mode"] == f"AI research agent ({research_agent.MODELS[1]})"


def test_conversation_is_converted_for_groq():
    contents = [{"role": "user", "parts": [{"text": "brief"}]},
                {"role": "model", "parts": [{"functionCall": {"id": "c1", "name": "get_advisory", "args": {}}}]},
                {"role": "user", "parts": [{"functionResponse": {"id": "c1", "name": "get_advisory", "response": {}}}]}]
    assert [m["role"] for m in research_agent.to_messages(contents)] == ["system", "user", "assistant", "tool"]
    assert research_agent.json_schema({"type": "OBJECT"}) == {"type": "object"}


def test_groq_is_preferred_when_its_key_is_set(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "g")
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    assert research_agent.provider()["llm"] is research_agent.call_groq
