"""Step 4 - notify application owners: GitHub Issues, plus optional email and Telegram."""
import os
import smtplib
from email.message import EmailMessage

import requests

from . import report

LABEL = "vuln-agent"


def github_api(method, path, **kwargs):
    url = f"https://api.github.com/repos/{os.environ['GITHUB_REPOSITORY']}{path}"
    r = requests.request(method, url, timeout=30, headers={
        "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
        "Accept": "application/vnd.github+json"}, **kwargs)
    r.raise_for_status()
    return r.json()


def sync_issue(app, findings, body, api=github_api):
    """One issue per application. Returns created | updated | unchanged | closed | clean."""
    marker = f"<!-- vuln-agent:app={app['name']} -->"
    existing, page = None, 1
    while existing is None:
        batch = api("GET", "/issues", params={"state": "open", "labels": LABEL,
                                              "per_page": 100, "page": page})
        existing = next((i for i in batch if marker in (i.get("body") or "")), None)
        if len(batch) < 100:
            break
        page += 1

    if not findings:
        if existing:
            api("POST", f"/issues/{existing['number']}/comments",
                json={"body": "Rescan found no known vulnerabilities. Closing."})
            api("PATCH", f"/issues/{existing['number']}", json={"state": "closed"})
            return "closed"
        return "clean"

    fp = f"<!-- fingerprint={report.fingerprint(findings)} -->"
    full = f"{marker}\n{fp}\n{body}"
    if existing is None:
        api("POST", "/issues", json={"title": report.title(app, findings), "body": full,
                                     "labels": [LABEL], "assignees": [app["owner"]]})
        return "created"
    notes = "### Agent research notes"
    gained_notes = notes in body and notes not in existing["body"]
    if fp in existing["body"] and not gained_notes:
        return "unchanged"
    api("PATCH", f"/issues/{existing['number']}",
        json={"title": report.title(app, findings), "body": full})
    api("POST", f"/issues/{existing['number']}/comments",
        json={"body": f"@{app['owner']} the report above has been updated (new findings, priorities or research notes)."})
    return "updated"


def send_email(app, subject, body):
    user, password = os.getenv("SMTP_USER"), os.getenv("SMTP_PASSWORD")
    to = app.get("email") or os.getenv("NOTIFY_EMAIL")
    if not (user and password and to):
        return False
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = user, to, subject
    msg.set_content(body)
    with smtplib.SMTP_SSL(os.getenv("SMTP_HOST") or "smtp.gmail.com", 465, timeout=30) as smtp:
        smtp.login(user, password)
        smtp.send_message(msg)
    return True


def send_telegram(text):
    token, chat = os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
    if not (token and chat):
        return False
    r = requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                      json={"chat_id": chat, "text": text[:4000]}, timeout=30)
    if not r.ok:  # do not print the URL: it contains the bot token
        raise RuntimeError(f"Telegram returned HTTP {r.status_code}")
    return True


def notify(app, findings, body, dry_run=False):
    if dry_run:
        return "dry-run"
    status = sync_issue(app, findings, body)
    if status in ("created", "updated"):
        subject = report.title(app, findings)
        repo = os.environ["GITHUB_REPOSITORY"]
        top = "\n".join(f"{f['priority']} {f['id']} {f['package']} {f['version']}" for f in findings[:5])
        short = f"{subject}\n\n{top}\n\nDetails: https://github.com/{repo}/issues?q=label%3A{LABEL}"
        for name, send in (("email", lambda: send_email(app, subject, body)),
                           ("telegram", lambda: send_telegram(short))):
            try:
                if send():
                    status += f" +{name}"
            except Exception as err:  # one failed channel must not stop the scan
                print(f"warning: {name} notification failed: {type(err).__name__}")
    return status
