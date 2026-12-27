# Project report: Agentic Vulnerability Research Agent

## Problem
Application owners often learn about vulnerable components late, and raw scanner output does not say what to fix first.

## Objective
Continuously scan applications, research the risk of each finding, and notify the right owner with a prioritised, readable report.

## Users
Application owners (receive notifications) and the security team (maintains the inventory and reviews reports).

## Design

| Component | Role | Why |
|---|---|---|
| GitHub Actions | scheduler and runtime | free for public repositories, no server |
| OSV, CISA KEV, EPSS | facts | public, no API key |
| Rule-based scoring | priority | repeatable and auditable |
| LLM with tool calling (Groq or Gemini) | research and explanation | turns advisories into application-specific advice |
| GitHub Issues, email, Telegram | notification | ownership and tracking |

**Key decision:** the LLM explains risk but does not decide it. A wrong or manipulated model answer cannot downgrade a finding.

## Agent loop
1. The model receives the application context and its top 3 findings.
2. It calls `get_advisory` or `check_exploitation` as it sees fit.
3. It calls `submit_assessment`. On the last of 6 turns this call is forced.
4. Code validates the answer and drops unknown finding IDs.

## Testing
Offline tests in `tests/test_agent.py` cover manifest parsing, de-duplication, CVSS v4 scoring, the KEV override, the agent loop, rejection of invented findings, the no-key fallback, notification de-duplication and mention neutralising.

## Results
See `reports/latest.md`, which each run regenerates from live data.

## Responsible AI and security
Untrusted-input handling, least-privilege workflow permissions, secrets kept in GitHub Actions secrets, only public package names sent to external services, and a human decides on remediation (the agent never patches anything).

## Future work
Lock-file and container image scanning, cloud asset scanning (for example Amazon Inspector), automatic fix pull requests with human approval, SLA escalation, and ticketing integration.
