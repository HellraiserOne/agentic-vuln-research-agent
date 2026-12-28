# Agentic Vulnerability Research Agent

**Capstone project, Agentic AI (Hero Vired)**
IT & Technology Services > Cybersecurity & Identity > Research Agent > Security Vulnerability Automation

> Agent continuously scans systems for vulnerabilities and automatically notifies application owners with risk details.

## What it does

```mermaid
flowchart LR
    T[Daily schedule / manual run] --> S[Scanner<br/>reads app manifests]
    S --> O[(OSV)]
    O --> E[Enrich and score]
    K[(CISA KEV)] --> E
    P[(FIRST EPSS)] --> E
    E --> A[Research agent<br/>LLM + tools]
    A --> N[Notify owner<br/>Issue, email, Telegram]
    A --> R[reports/latest.md]
```

1. **Scan:** reads each application's dependencies from `inventory/apps.yaml` and looks them up in OSV.
2. **Enrich:** adds "is it being exploited now" (CISA KEV) and "how likely is exploitation" (EPSS).
3. **Score:** fixed, auditable rules combine severity, exploitation and business context.
4. **Research:** an LLM agent chooses which tools to call, then explains impact and remediation.
5. **Notify:** one GitHub Issue per application, assigned to the owner. Unchanged results are not re-sent, and the issue closes itself when the findings are gone.

## See the results

- [Latest scan report](reports/latest.md)
- Repository **Issues** tab: the owner notifications
- Repository **Actions** tab: every run and its logs

## Screenshots

Captured from the GitHub Android app.

| Scan runs (GitHub Actions) | Owner notifications (GitHub Issues) |
|---|---|
| <img src="docs/screenshots/workflow-runs.jpg" width="320" alt="Successful vulnerability scan runs"> | <img src="docs/screenshots/owner-issues.jpg" width="320" alt="One security issue per application"> |

**Agent research notes and tool calls (order-service)**

<img src="docs/screenshots/agent-research-notes.jpg" width="420" alt="Upgrade plan, agent research notes and tool calls in the order-service issue">

## Risk model

| Part | Points | Source |
|---|---|---|
| Severity | CVSS x 4 (max 40; 5.0 assumed if unscored) | OSV |
| Exploitation | 35 if in KEV, otherwise EPSS x 35 | CISA, FIRST |
| Business context | criticality (1.5 to 15) + 10 if internet facing | inventory |

| Priority | Rule | Fix within |
|---|---|---|
| P1 | In KEV, or score 75+ | 2 days |
| P2 | Score 55+ | 7 days |
| P3 | Score 35+ | 30 days |
| P4 | Below 35 | 90 days |

The weights and deadlines are design choices for this project, not an industry standard.

## Why this is agentic

The model is given a goal and three tools (`get_advisory`, `check_exploitation`, `submit_assessment`) and decides what to look up before it answers. The loop is in [`agent/research_agent.py`](agent/research_agent.py), and each report lists the tool calls it made.

## Guardrails

- Priority and deadlines are computed by code. The LLM cannot change them.
- Findings the model invents are dropped.
- The model cannot submit until it has read the advisory for each finding it was given.
- The upgrade version is calculated by code across all findings for a package.
- Advisory text is treated as untrusted data (prompt-injection defence). The model has no tool that sends or changes anything.
- Mentions in advisory and AI text are neutralised.
- Without an API key, or if the model fails, the run continues with rule-based reports.
- If the KEV catalog cannot be loaded, the run fails instead of under-ranking risk.

## Data sources

| Source | Used for | Link to the course data sheet |
|---|---|---|
| CISA Known Exploited Vulnerabilities | active exploitation | U.S. government open data, as covered by the Data.gov entry |
| OSV.dev | vulnerabilities per package version | Extra public API, not listed in the sheet |
| FIRST EPSS | exploitation probability | Extra public API, not listed in the sheet |

## Setup (works from a phone browser)

1. **Model key (enables the AI notes):** create a free key at https://console.groq.com/keys (Groq), or use a Google Gemini key.
2. In this repo: **Settings > Secrets and variables > Actions > New repository secret**, name `GROQ_API_KEY` (or `GEMINI_API_KEY`). If both exist, Groq is used.
3. **Actions > Vulnerability scan > Run workflow.**

It then runs daily at about 08:00 IST.

### Optional notification channels (repository secrets)

| Channel | Secrets |
|---|---|
| Email (Gmail app password) | `SMTP_USER`, `SMTP_PASSWORD`, `NOTIFY_EMAIL` |
| Telegram | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` |

## Project layout

```
agent/          scanner, feeds, risk scoring, research agent, report, notify, main
inventory/      applications and their owners
demo_apps/      intentionally vulnerable manifests (never installed)
tests/          offline tests
reports/        written by each run
docs/           project report
```

## Run locally (PowerShell, optional)

```powershell
pip install -r requirements.txt pytest
python -m pytest -q
$env:GROQ_API_KEY = "<your key>"
python -m agent.main --dry-run
```

## Limitations

- Covers application dependencies (pinned `requirements.txt`, direct `package.json` and `pom.xml` entries). It does not scan hosts, networks, containers or transitive dependencies.
- "Continuous" means scheduled daily and on every change, not real time.
- The research agent looks at the top 3 findings per application.
- No reachability analysis: a listed vulnerability may not be exploitable in the way the application uses the library.
- AI-written notes can be wrong; check the linked advisory.
- Issues in a public repository are public. Use a private repository for real systems.
