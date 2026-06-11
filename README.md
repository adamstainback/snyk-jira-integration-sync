# snyk-jira-sync

A Python script that exports Snyk issues via the Snyk REST Export API, creates Jira tickets for open issues, and syncs Snyk lifecycle status back to existing Jira tickets via label updates — enabling Jira Automation rules to react to Snyk status changes (resolved, ignored, etc.).

This script is intentionally a **logic outline** — a working reference implementation you can adapt, extend, or schedule to fit your specific workflow.

> [!WARNING]
> **Proof-of-concept / reference implementation — not production-ready.**
> This demonstrates how Snyk's APIs can be composed into an automation pattern.
> It is **not** an official Snyk-supported tool or product feature, and should be
> reviewed, tested, and hardened before use in any customer or production
> environment.
>
> **Support boundary:** this exists to bootstrap automation and reduce field
> friction. Long-term ownership and maintenance of the resulting automation
> should remain with the adopting engineering team.

---

## Repo layout

| File | Purpose |
|---|---|
| `snyk-jira-sync.py` | Main script — export Snyk issues, create Jira tickets, sync status labels |
| `verify-jira-uniqueness.py` | Audit tool — confirms every `snyk-instance-*` label is unique (no duplicate tickets) |
| `delete-jira-tickets.py` | Destructive cleanup tool for test environments — see `DELETE-README.md` |
| `requirements.txt` | Python dependencies (`requests`, `pandas`) |
| `README.md` / `DELETE-README.md` | This guide / the delete-tool guide |

All credentials are read from environment variables — nothing is hardcoded. CSV output files and Snyk data dumps are generated at runtime and git-ignored.

---

## How it works

```
Snyk Export API (async job)
        │
        ▼
  Poll until FINISHED
        │
        ▼
  Download CSV part(s) → filter rows
        │
        ▼
  Query Jira: all issues in project with label=snyk
        │
        ▼
  Build instance label index (hash → Jira key[])
        │
        ├─── Issue already has a Jira ticket? ──► UPDATE: sync snyk-* labels
        │                                         (status, severity, org, etc.)
        │
        └─── No Jira ticket + status=open? ──────► CREATE via Snyk V1 API
                                                   (stamp with instance label)
```

Two distinct operations happen per run:

- **CREATE**: Only for `open` issues with no existing Jira ticket. Uses the Snyk V1 Jira endpoint (requires Snyk ↔ Jira integration configured in the Snyk UI).
- **SYNC**: For any Snyk issue that already has a Jira ticket (found via instance label). Updates the `snyk-*` labels on the Jira ticket to reflect the current Snyk status. This is what enables Jira Automation rules to close or transition tickets when Snyk marks an issue resolved or ignored.

---

## Prerequisites

| Requirement | Notes |
|---|---|
| Python 3.8+ | |
| `requests`, `pandas` | `pip install requests pandas` |
| `SNYK_TOKEN` | Service account with Group Viewer + Org Editor permissions |
| `SNYK_GROUP_ID` | Your Snyk Group UUID |
| `JIRA_BASE_URL` | e.g. `https://yourorg.atlassian.net` |
| `JIRA_EMAIL` | Atlassian account email for API auth |
| `JIRA_API_TOKEN` | Atlassian API token (not your password) |
| Snyk ↔ Jira integration configured | In Snyk UI → Integrations → Jira, per org — required for ticket creation |

```bash
pip install -r requirements.txt   # requests, pandas

export SNYK_TOKEN=your-snyk-token
export SNYK_GROUP_ID=your-group-uuid
export JIRA_BASE_URL=https://yourorg.atlassian.net
export JIRA_EMAIL=you@yourorg.com
export JIRA_API_TOKEN=your-atlassian-api-token
```

---

## Quick start

**Step 1 — Dry run first.** See what would be created or updated without touching Jira:
```bash
python snyk-jira-sync.py \
  --jira-project-key SEC \
  --severity critical,high \
  --dry-run
```

**Step 2 — Test with a small batch.** Use `--limit` to create a handful of tickets and validate they look right before opening the floodgates. Large Snyk groups can surface thousands of qualifying issues on first run.
```bash
python snyk-jira-sync.py \
  --jira-project-key SEC \
  --severity critical,high \
  --limit 10
```

**Step 3 — Production run.** Scope tightly before removing `--limit`. Use `--introduced-after` to avoid creating tickets for your entire historical backlog, `--project-types` to target specific ecosystems, and `--org-id` to limit to the orgs you care about:
```bash
python snyk-jira-sync.py \
  --jira-project-key SEC \
  --jira-issue-type Task \
  --updated-from 2023-02-01T00:00:00Z \
  --severity critical,high \
  --statuses open,resolved,ignored \
  --project-types npm,pip,gradle \
  --org-id your-org-uuid \
  --introduced-after 2026-01-01T00:00:00Z \
  --limit 50
```

> `--introduced-after` is the most important flag for a first production run — without it the script will attempt to create tickets for every qualifying issue ever seen in Snyk, not just recent ones. Existing Jira tickets still sync labels regardless of this flag.


---

## Deduplication: how it finds existing Jira tickets

At the start of each run, the script queries Jira for all issues in the target project with the label `snyk`. It then builds an in-memory index:

```
snyk-instance-{hash} → [JIRA-123, JIRA-456, ...]
```

The instance label is a deterministic SHA-1 hash of the Snyk issue identity:

```python
raw = "org_id||project_id||problem_id"
digest = sha1(raw).hexdigest()[:20]
label  = f"snyk-instance-{digest}"
```

This means deduplication **does not rely on Snyk's `JIRA_ISSUES` or `HAS_JIRA_ISSUE_ASSIGNED` export fields**. As long as the Jira ticket has the correct `snyk-instance-*` label, the script will find it — even if the ticket was created by a different tool, on a different run, or Snyk's own tracking fields are stale.

**Fallback for older tickets**: if a Jira ticket was created before instance labels were introduced, the script falls back to `LATEST_JIRA_ISSUE` and `JIRA_ISSUES` from the Snyk export and checks whether those keys exist in the Jira index.

**Within-run deduplication**: a `seen_keys` set prevents processing the same `org+project+problem` combination twice if it appears in the export more than once.

---

## Jira labels

Every Jira ticket managed by this script carries a structured set of `snyk-*` labels. On each sync run, these are rewritten to reflect the current state in Snyk. Non-`snyk-*` labels on the ticket are left untouched.

| Label | Example | Purpose |
|---|---|---|
| `snyk` | `snyk` | Marks the ticket as Snyk-managed; used in the startup Jira query |
| `snyk-sev-{severity}` | `snyk-sev-critical` | Current severity |
| `snyk-product-{product}` | `snyk-product-snyk-open-source` | Snyk product that found the issue |
| `snyk-org-{org-slug}` | `snyk-org-my-org` | Source Snyk org |
| `snyk-project-type-{type}` | `snyk-project-type-npm` | Project type |
| `snyk-problem-{problem_id}` | `snyk-problem-snyk-js-lodash-...` | CVE/vulnerability ID; shared across projects |
| `snyk-instance-{sha1}` | `snyk-instance-a3f9c2...` | Unique per org+project+problem; primary dedup key |
| `snyk-sync-status-{status}` | `snyk-sync-status-resolved` | **Current Snyk status** — the key label for Jira Automation |

Label values are slugified (lowercased, non-alphanumeric → `-`, max 80 chars). Up to 20 labels per ticket.

### Using labels in Jira Automation

The `snyk-sync-status-*` label is updated on every sync run. You can trigger Jira Automation rules on label changes:

```
Trigger: Issue labeled
Condition: label matches "snyk-sync-status-resolved"
Action: Transition issue → Done
```

```
Trigger: Issue labeled
Condition: label matches "snyk-sync-status-ignored"
Action: Transition issue → Won't Fix / Close
```

**Example JQL queries:**
```
# All open Snyk issues in this project
project = SEC AND labels = "snyk-sync-status-open"

# Resolved in Snyk but not yet closed in Jira
project = SEC AND labels = "snyk-sync-status-resolved" AND status != Done

# Critical issues from a specific org
project = SEC AND labels = "snyk-sev-critical" AND labels = "snyk-org-my-org"
```

---

## CLI reference

| Flag | Default | Description |
|---|---|---|
| `--group-id` | `$SNYK_GROUP_ID` | Snyk Group UUID |
| `--export-api-version` | `2024-10-15` | Snyk REST export API version |
| `--updated-from` | `2026-04-01T00:00:00Z` | Export issues updated after this timestamp |
| `--updated-to` | now | Export issues updated before this timestamp |
| `--introduced-after` | _(none)_ | Only **create** tickets for issues first introduced on or after this date. Existing tickets still sync regardless. See note below on how this interacts with `--updated-from`. |
| `--org-id` | _(all orgs)_ | Limit to one or more org UUIDs. Repeat flag for multiple. |
| `--severity` | `critical,high` | Comma-separated severity filter |
| `--statuses` | `open,resolved,ignored` | Snyk issue statuses to include. Include all statuses you want to sync labels for, not just `open`. |
| `--project-types` | _(all)_ | Comma-separated project type filter, e.g. `npm,sast` |
| `--limit` | _(none)_ | Max new ticket creates (does not cap label sync updates) |
| `--dry-run` | `false` | Log what would be created or updated without calling any APIs |
| `--no-custom-fields` | `false` | Send empty body to Snyk Jira create endpoint (uses Snyk defaults) |
| `--jira-project-key` | _(required)_ | Jira project key, e.g. `SEC` |
| `--jira-issue-type` | _(none)_ | Jira issue type name, e.g. `Bug` or `Task` |
| `--include-deleted` | `false` | Include deleted issues in export (filtered before sync) |
| `--include-deactivated` | `false` | Include deactivated issues in export |
| `--export-output-csv` | `snyk_export_for_jira_<ts>.csv` | Raw combined export CSV |
| `--filtered-output-csv` | `snyk_filtered_for_jira_<ts>.csv` | Post-filter CSV (what gets processed) |
| `--action-log-csv` | `snyk_jira_action_log_<ts>.csv` | Per-row action log |
| `--keep-part-files` | `false` | Keep intermediate CSV parts from the export |

### `--updated-from` vs `--introduced-after`

These two flags are easy to confuse but control very different things:

| Flag | Controls | Affects |
|---|---|---|
| `--updated-from` | Which issues Snyk exports | Both CREATE and SYNC |
| `--introduced-after` | Which new issues get a Jira ticket | CREATE only |

**`--updated-from`** is the export window. A wider window means more issues returned by Snyk — including old ones you may have already ticketed. Every issue in the export will either be created or synced.

**`--introduced-after`** gates new ticket creation only. Issues first seen in Snyk before this date won't get new tickets, but if they already have a Jira ticket it will still get its labels synced.

The combination to use for a controlled production run: wide `--updated-from` to catch all status changes, tight `--introduced-after` to avoid creating tickets for old backlog:

```bash
# Sync everything updated in the last 30 days,
# but only CREATE tickets for issues introduced in the last 90 days
python snyk-jira-sync.py \
  --jira-project-key SEC \
  --updated-from 2026-04-01T00:00:00Z \
  --introduced-after 2026-02-01T00:00:00Z \
  --statuses open,resolved,ignored \
  --severity critical,high
```

---

## Output files

### Action log CSV (`snyk_jira_action_log_*.csv`)

One row per Snyk issue processed. Key columns:

| `ACTION` | `REASON` | Meaning |
|---|---|---|
| `CREATED` | `CREATED_OPEN_ISSUE_VIA_SNYK_API` | New Jira ticket created |
| `UPDATED` | `SYNCED_JIRA_LABELS` | Labels updated on existing ticket |
| `WOULD_CREATE` | `DRY_RUN_CREATE_OPEN_ONLY` | Would create (dry run) |
| `WOULD_UPDATE` | `DRY_RUN_SYNC_LABELS` | Would update labels (dry run) |
| `SKIP` | `DUPLICATE_IN_RUN` | Same org+project+problem seen twice in export |
| `SKIP` | `NO_EXISTING_JIRA_FOR_NON_OPEN_STATUS` | Issue is resolved/ignored but no Jira ticket exists — nothing to sync |
| `SKIP` | `INTRODUCED_BEFORE_CUTOFF` | `--introduced-after` gate, open issue, no ticket yet |
| `SKIP` | `LIMIT_REACHED` | `--limit` cap hit |
| `SKIP` | `MISSING_REQUIRED_IDS` | Export row missing org/project/problem ID |
| `ERROR` | `CREATE_FAILED` / `CREATE_EXCEPTION` | Jira create failed |
| `ERROR` | `UPDATE_FAILED` / `UPDATE_EXCEPTION` | Label update failed |

---

## Scheduling

The script is designed to run on a regular schedule. The `snyk-sync-status-*` label is the mechanism that keeps Jira tickets in sync — each run refreshes it.

```bash
# Daily sync: export last 48h of changes, process all statuses

# macOS
python snyk-jira-sync.py \
  --jira-project-key SEC \
  --severity critical,high \
  --statuses open,resolved,ignored \
  --updated-from $(date -u -v-2d +%Y-%m-%dT%H:%M:%SZ) \
  --updated-to $(date -u +%Y-%m-%dT%H:%M:%SZ)

# Linux
python snyk-jira-sync.py \
  --jira-project-key SEC \
  --severity critical,high \
  --statuses open,resolved,ignored \
  --updated-from $(date -u -d "2 days ago" +%Y-%m-%dT%H:%M:%SZ) \
  --updated-to $(date -u +%Y-%m-%dT%H:%M:%SZ)
```

> **Why include resolved and ignored in `--statuses`?** The export must include these statuses for the label sync to fire on existing tickets. If you only export `open`, the script never sees resolved issues and the `snyk-sync-status-resolved` label never gets applied.

---

## Companion tools

### `verify-jira-uniqueness.py`
Queries all `snyk`-labeled tickets in a Jira project and verifies that every `snyk-instance-*` label is unique — i.e. no Snyk issue has been ticketed more than once. Run this before going live and after any large sync to confirm the instance label index is clean.

```bash
python verify-jira-uniqueness.py --jira-project-key SEC
```

### `delete-jira-tickets.py`
Deletes all `snyk`-labeled tickets in a project. Intended for test environment cleanup only — see `DELETE-README.md` before running.

---

## Extending this script

### Route to multiple Jira projects
`--jira-project-key` is a single value today. To route by org, severity, or project tag, compute the target key per-row inside `process_rows()` before the create/update call.

### Custom Jira fields
`build_description()` and `build_labels()` are the main field-mapping functions. For Jira custom fields (e.g. `customfield_10001`), extend the `fields` dict in `create_jira_issue_via_snyk()`.

### Jira status transitions (not just label sync)
The current sync only updates labels — Jira Automation handles the actual status transition. To do it directly, add a `POST /rest/api/3/issue/{key}/transitions` call in the update path, using the `snyk-sync-status-*` value to pick the transition ID.

### Additional filtering
`filter_rows()` is the place to add predicates: EPSS score threshold, asset class, project tag, reachability, etc.

---

## Jira Automation: closing and triaging tickets by Snyk status

The `snyk-sync-status-*` label is the bridge between this script and Jira Automation. Every sync run rewrites this label to reflect the current Snyk status — Jira Automation rules watch for the label change and handle the actual ticket transition. This is why the script applies so many labels.

In Jira, go to **Project Settings → Automation → Create rule** to set these up.

---

### Close tickets when Snyk resolves an issue

```
Trigger:   Issue updated
Condition: Label added matches "snyk-sync-status-resolved"
Action:    Transition issue → Done
```

---

### Move tickets to Won't Fix when ignored in Snyk

```
Trigger:   Issue updated
Condition: Label added matches "snyk-sync-status-ignored"
Action:    Transition issue → Won't Fix
```

> If your workflow uses a different status name (e.g. "Closed", "Accepted Risk"), swap it in the transition action.

---

### Re-open a ticket if Snyk marks it open again

Snyk can flip an issue back to `open` if a fix is reverted or a new scan detects it. This rule catches that:

```
Trigger:   Issue updated
Condition: Label added matches "snyk-sync-status-open"
           AND Issue status is one of: Done, Won't Fix, Closed
Action:    Transition issue → To Do (or your backlog status)
           Comment: "Snyk issue re-opened — re-entering backlog."
```

---

### Route by severity on creation

```
Trigger:   Issue created
Condition: Label matches "snyk-sev-critical"
Action:    Assign to security team lead
           Set priority → Highest
```

```
Trigger:   Issue created
Condition: Label matches "snyk-sev-high"
Action:    Set priority → High
```

---

### Escalate critical tickets that haven't been touched

```
Trigger:   Scheduled — daily
Condition: Label matches "snyk-sev-critical"
           AND Label matches "snyk-sync-status-open"
           AND Issue was last updated more than 7 days ago
Action:    Comment: "Critical Snyk issue unresolved for 7+ days."
           Notify assignee
```

---

### JQL for dashboards and board filters

These queries are useful for Jira board filters, gadgets, or just keeping tabs on the sync:

```
# Everything currently open in Snyk
labels = "snyk-sync-status-open"

# Resolved in Snyk but ticket not yet closed
labels = "snyk-sync-status-resolved" AND status != Done

# Ignored in Snyk but ticket still open
labels = "snyk-sync-status-ignored" AND status not in (Done, "Won't Fix")

# All critical issues from a specific org
labels = "snyk-sev-critical" AND labels = "snyk-org-my-org"

# All issues for a specific CVE across every project
labels = "snyk-problem-snyk-js-lodash-1040724"
```

---

## Known limitations

- **`--jira-project-key` is required.** The startup Jira query is scoped to one project. To sync across multiple projects, run the script once per project.
- **Label sync only.** Status transitions in Jira (e.g. closing a ticket) must be handled by a Jira Automation rule reacting to the `snyk-sync-status-*` label — the script does not call the Jira transitions API directly.
- **Export filters are applied in-memory.** `--severity`, `--statuses`, `--org-id`, and `--project-types` filter the downloaded CSV; the export request itself fetches all issues in the time window. For large groups, this means downloading more data than necessary. To push filters into the export API request, pass the parsed args into `initiate_export()` in `main()`.
- **No retry/backoff.** Transient Jira API errors (429, 5xx) appear as `ERROR` rows in the action log. Re-run with the same time window; the instance label index ensures already-synced tickets are handled correctly.
- **SHA-1 collision risk is negligible** for this use case (20 hex chars = 80 bits of space across org+project+problem combos).
