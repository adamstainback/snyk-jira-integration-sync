# delete-jira-tickets.py

> **DESTRUCTIVE SCRIPT — FOR TESTING AND CLEANUP ONLY**
>
> This script permanently deletes Jira issues. There is no confirmation prompt, no dry-run mode, and no undo. Do not run this against a production Jira project unless you fully understand what it will delete and have verified the JQL query first.

---

## What it does

Queries Jira for all issues matching a JQL filter and **permanently deletes every one of them** via the Jira REST API.

The JQL is built from the `JIRA_PROJECT_KEY` environment variable:
```
project = $JIRA_PROJECT_KEY AND labels = snyk
```

This will match every ticket in the project that carries the `snyk` label — which is every ticket ever created by `snyk-jira-sync.py`. This is intentional for test environment cleanup, and catastrophic if run against the wrong project.

---

## Intended use cases

- Cleaning up tickets created during a dry-run validation or demo
- Resetting a test Jira project before re-running the sync script with different parameters
- Removing a batch of incorrectly created tickets before going live

---

## Before you run it

**Step 1 — Set `JIRA_PROJECT_KEY`.**
The project key comes from the `JIRA_PROJECT_KEY` environment variable; the script exits if it is not set:
```bash
export JIRA_PROJECT_KEY=SEC
```
Double-check this points at your intended target project before running — every `snyk`-labeled ticket in it will be deleted.

**Step 2 — Verify the JQL.**
The default `labels = snyk` will match all Snyk-managed tickets. If you want to scope the delete further (e.g. only tickets created during a specific test run, or only a specific severity), tighten the `JQL` value (line 13) before running:
```python
# Examples of more targeted JQL:
JQL = f'project = {PROJECT_KEY} AND labels = snyk AND labels = "snyk-sev-critical"'
JQL = f'project = {PROJECT_KEY} AND labels = "snyk-instance-a3f9c2..."'
JQL = f'project = {PROJECT_KEY} AND labels = snyk AND created >= "2026-05-01"'
```

**Step 3 — Run a search first.**
The script prints the count and each ticket key before deleting. If you want to see what would be deleted without deleting it, comment out the delete block and let it run through just `search_issues()`:
```python
# Comment this out to preview only:
# resp = requests.delete(...)
```

**Step 4 — Check your Jira permissions.**
Deleting issues in Jira requires the `Delete Issues` project permission. Deletion is permanent and bypasses the Jira trash/recycle bin depending on your instance configuration.

---

## Setup

Same environment variables as `snyk-jira-sync.py`, plus `JIRA_PROJECT_KEY`:

```bash
export JIRA_BASE_URL=https://yourorg.atlassian.net
export JIRA_EMAIL=you@yourorg.com
export JIRA_API_TOKEN=your-atlassian-api-token
export JIRA_PROJECT_KEY=SEC
```

---

## Running it

```bash
python delete-jira-tickets.py
```

Output will look like:
```
Found 47 issues matching: project = JAIA AND labels = snyk
Deleting JAIA-1: [CRITICAL] lodash Prototype Pollution (my-repo)
Deleted JAIA-1
Deleting JAIA-2: [HIGH] CVE-2021-44228 log4j (another-repo)
Deleted JAIA-2
...
```

---

## This script has no safety net

- No dry-run flag
- No confirmation prompt
- No limit on how many tickets it deletes
- No rollback

If you need to scope the blast radius, edit the JQL before running. If you are unsure, do not run it.
