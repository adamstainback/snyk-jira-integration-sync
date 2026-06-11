import os
import re
import csv
import json
import time
import hashlib
import argparse
import requests
import pandas as pd
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Set, Tuple

# ============================================================
# Config
# ============================================================

REST_BASE_URL = "https://api.snyk.io/rest"
V1_BASE_URL = "https://api.snyk.io/v1"

DEFAULT_EXPORT_API_VERSION = "2024-10-15"
DEFAULT_EXPORT_UPDATED_FROM = "2026-04-01T00:00:00Z"
DEFAULT_SYNC_STATUSES = "open,resolved,ignored"

SNYK_TOKEN = os.getenv("SNYK_TOKEN")
SNYK_GROUP_ID = os.getenv("SNYK_GROUP_ID")

JIRA_BASE_URL = os.getenv("JIRA_BASE_URL")
JIRA_EMAIL = os.getenv("JIRA_EMAIL")
JIRA_API_TOKEN = os.getenv("JIRA_API_TOKEN")

REST_HEADERS = {
    "Authorization": f"token {SNYK_TOKEN}",
    "Content-Type": "application/json",
    "Accept": "application/json",
}

V1_HEADERS = {
    "Authorization": f"token {SNYK_TOKEN}",
    "Content-Type": "application/json",
    "Accept": "application/json",
}

JIRA_HEADERS = {
    "Accept": "application/json",
    "Content-Type": "application/json",
}

# snyk-sync-status-{open|resolved|ignored} — updated every run; Jira Automation rules trigger on this label to close/transition tickets
SYNC_STATUS_LABEL_PREFIX = "snyk-sync-status-"
# snyk-problem-{problem_id} — shared across all projects that surface the same CVE/vulnerability
PROBLEM_LABEL_PREFIX = "snyk-problem-"
# snyk-instance-{sha1} — unique per org+project+problem combo; primary dedup key (see build_instance_label)
INSTANCE_LABEL_PREFIX = "snyk-instance-"


# ============================================================
# Helpers
# ============================================================

def now_utc_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def timestamp_compact() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def parse_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None

    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    try:
        if pd.isna(value):
            return None
    except Exception:
        pass

    s = str(value).strip()
    if not s or s.lower() in {"nan", "none", "null"}:
        return None

    # fromisoformat() in Python < 3.11 doesn't accept the trailing Z
    normalized = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    return None


def is_introduced_on_or_after(row: pd.Series, introduced_after: Optional[str]) -> bool:
    if not introduced_after:
        return True

    cutoff = parse_datetime(introduced_after)
    introduced = parse_datetime(row.get("FIRST_INTRODUCED"))

    if cutoff is None or introduced is None:
        return False

    return introduced >= cutoff


def blank(value: Any) -> bool:
    if value is None:
        return True
    if pd.isna(value):
        return True
    return str(value).strip() == ""


def csv_list_cell_to_text(value: Any) -> str:
    if blank(value):
        return ""
    s = str(value).strip()
    if s.startswith("[") and s.endswith("]"):
        try:
            parsed = json.loads(s)
            if isinstance(parsed, list):
                return ", ".join(str(x) for x in parsed)
        except Exception:
            pass
    return s


def safe_slug(text: str, max_len: int = 80) -> str:
    text = re.sub(r"[^a-zA-Z0-9\\-_.]+", "-", text.strip().lower())
    text = re.sub(r"-{2,}", "-", text).strip("-")
    return text[:max_len] if len(text) > max_len else text


def is_deleted(row: pd.Series) -> bool:
    return (
        not blank(row.get("ISSUE_DELETED_AT"))
        or not blank(row.get("PROJECT_DELETED_AT"))
        or not blank(row.get("GROUP_DELETED_AT"))
    )


def parse_csv_json_list(value: Any) -> List[str]:
    if blank(value):
        return []

    s = str(value).strip()

    if s.startswith("[") and s.endswith("]"):
        try:
            parsed = json.loads(s)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except Exception:
            pass

    return [s]


def parse_jira_keys_from_row(row: pd.Series) -> List[str]:
    keys: List[str] = []

    latest = row.get("LATEST_JIRA_ISSUE")
    if not blank(latest):
        keys.append(str(latest).strip())

    for item in parse_csv_json_list(row.get("JIRA_ISSUES")):
        item = str(item).strip()
        if item and item not in keys:
            keys.append(item)

    return keys


def build_summary(row: pd.Series) -> str:
    severity = str(row.get("ISSUE_SEVERITY", "")).strip().upper()
    title = str(row.get("PROBLEM_TITLE", "")).strip()
    package_name_version = str(row.get("PACKAGE_NAME_AND_VERSION", "")).strip()
    project_name = str(row.get("PROJECT_NAME", "")).strip()

    parts = [
        p for p in [
            f"[{severity}]" if severity else "",
            title,
            package_name_version if package_name_version else "",
            f"({project_name})" if project_name else "",
        ]
        if p
    ]

    summary = " ".join(parts)
    return summary[:250]


def build_description(row: pd.Series) -> str:
    lines = []

    def add(label: str, key: str):
        val = row.get(key)
        if not blank(val):
            lines.append(f"{label}: {val}")

    def add_list(label: str, key: str):
        val = csv_list_cell_to_text(row.get(key))
        if val:
            lines.append(f"{label}: {val}")

    lines.append("Snyk issue automatically routed to Jira via Snyk API.")
    lines.append("")

    add("Problem ID", "PROBLEM_ID")
    add("Title", "PROBLEM_TITLE")
    add("Severity", "ISSUE_SEVERITY")
    add("Snyk Sync Status", "ISSUE_STATUS")
    add("Score", "SCORE")
    add("EPSS Score", "EPSS_SCORE")
    add("EPSS Percentile", "EPSS_PERCENTILE")
    add_list("CVE", "CVE")
    add_list("CWE", "CWE")
    add("Exploit Maturity", "EXPLOIT_MATURITY")
    add("Product", "PRODUCT_NAME")
    add("Issue Type", "ISSUE_TYPE")
    add("Issue Sub Type", "ISSUE_SUB_TYPE")
    add("Project Name", "PROJECT_NAME")
    add("Project ID", "PROJECT_PUBLIC_ID")
    add("Org ID", "ORG_PUBLIC_ID")
    add("Project URL", "PROJECT_URL")
    add("Issue URL", "ISSUE_URL")
    add("Vuln DB URL", "VULN_DB_URL")
    add("Package", "PACKAGE_NAME_AND_VERSION")
    add("Direct Dependency", "EXISTS_IN_DIRECT_DEPENDENCY")
    add("Fixed In Available", "FIXED_IN_AVAILABLE")
    add_list("Fixed In Version", "FIXED_IN_VERSION")
    add_list("Semver Vulnerable Range", "SEMVER_VULNERABLE_RANGE")
    add("Reachability", "REACHABILITY")
    add("First Introduced", "FIRST_INTRODUCED")
    add("Last Introduced", "LAST_INTRODUCED")
    add("Publication Date", "VULNERABILITY_PUBLICATION_DATE")
    add("Project Target", "PROJECT_TARGET_DISPLAY_NAME")
    add("Project Target Ref", "PROJECT_TARGET_REF")
    add("Project Source URL", "PROJECT_TARGET_UPSTREAM_URL")
    add("Project Type", "PROJECT_TYPE_DISPLAY_NAME")
    add("Project Origin", "PROJECT_ORIGIN")
    add("Updated At", "UPDATED_AT")

    return "\n".join(lines)


def build_problem_label(problem_id: str) -> str:
    # One label per CVE/vulnerability ID, shared across every project that surfaces it
    return f"{PROBLEM_LABEL_PREFIX}{safe_slug(problem_id, max_len=200)}"


def build_instance_label(row: pd.Series) -> str:
    # || separator prevents collisions where concatenated field values could overlap
    raw = "||".join(
        [
            str(row.get("ORG_PUBLIC_ID", "")).strip(),
            str(row.get("PROJECT_PUBLIC_ID", "")).strip(),
            str(row.get("PROBLEM_ID", "")).strip(),
        ]
    )
    # 20 hex chars = 80 bits; truncated to stay well within Jira's label length limit
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:20]
    return f"{INSTANCE_LABEL_PREFIX}{digest}"


def build_sync_status_label(issue_status: str) -> str:
    return f"{SYNC_STATUS_LABEL_PREFIX}{safe_slug(issue_status, max_len=40)}"


def build_labels(row: pd.Series) -> List[str]:
    problem_id = str(row.get("PROBLEM_ID", "")).strip()
    issue_status = str(row.get("ISSUE_STATUS", "")).strip().lower()

    labels = [
        "snyk",
        f"snyk-sev-{safe_slug(str(row.get('ISSUE_SEVERITY', 'unknown')))}",
        f"snyk-product-{safe_slug(str(row.get('PRODUCT_NAME', 'unknown')), max_len=80)}",
        f"snyk-org-{safe_slug(str(row.get('ORG_SLUG', 'unknown')), max_len=80)}",
        f"snyk-project-type-{safe_slug(str(row.get('PROJECT_TYPE', 'unknown')), max_len=80)}",
        build_problem_label(problem_id),
        build_instance_label(row),
        build_sync_status_label(issue_status),
    ]

    # List instead of set to preserve insertion order (Jira displays labels in order)
    deduped = []
    for label in labels:
        if label and label not in deduped:
            deduped.append(label)

    return deduped[:20]


def make_dedupe_key(row: pd.Series) -> Tuple[str, str, str]:
    return (
        str(row.get("ORG_PUBLIC_ID", "")).strip(),
        str(row.get("PROJECT_PUBLIC_ID", "")).strip(),
        str(row.get("PROBLEM_ID", "")).strip(),
    )


def dedupe_key_to_str(key: Tuple[str, str, str]) -> str:
    return "||".join(key)


def export_columns() -> List[str]:
    return [
        "PROBLEM_ID",
        "GROUP_PUBLIC_ID",
        "GROUP_DISPLAY_NAME",
        "ORG_PUBLIC_ID",
        "ORG_SLUG",
        "ORG_DISPLAY_NAME",
        "EPSS_SCORE",
        "EPSS_PERCENTILE",
        "ISSUE_SEVERITY",
        "SCORE",
        "NVD_SCORE",
        "PROBLEM_TITLE",
        "CVE",
        "CWE",
        "VULN_DB_URL",
        "NVD_SEVERITY",
        "PROJECT_NAME",
        "PROJECT_URL",
        "PROJECT_PUBLIC_ID",
        "PROJECT_IS_MONITORED",
        "PROJECT_OWNER_USERNAME",
        "PROJECT_ORIGIN",
        "PROJECT_CRITICALITIES",
        "PROJECT_ENVIRONMENTS",
        "PROJECT_LIFECYCLES",
        "PROJECT_TAGS",
        "PROJECT_TARGET_DISPLAY_NAME",
        "PROJECT_TARGET_REF",
        "PROJECT_COLLECTIONS",
        "EXPLOIT_MATURITY",
        "EXPLOIT_MATURITY_CVSS_V4",
        "COMPUTED_FIXABILITY",
        "FIRST_INTRODUCED",
        "LAST_INTRODUCED",
        "LAST_IGNORED",
        "LAST_RESOLVED",
        "PRODUCT_NAME",
        "ISSUE_URL",
        "ISSUE_STATUS",
        "ISSUE_TYPE",
        "ISSUE_SUB_TYPE",
        "FIXED_IN_AVAILABLE",
        "FIXED_IN_VERSION",
        "EXISTS_IN_DIRECT_DEPENDENCY",
        "SEMVER_VULNERABLE_RANGE",
        "INTRODUCTION_CATEGORY",
        "VULNERABILITY_PUBLICATION_DATE",
        "PACKAGE_NAME_AND_VERSION",
        "SNYK_CVSS_SCORE",
        "SNYK_CVSS_VECTOR",
        "REACHABILITY",
        "GROUP_SLUG",
        "PROJECT_TYPE",
        "PROJECT_TYPE_DISPLAY_NAME",
        "PROJECT_TEST_FREQUENCY",
        "PROJECT_TARGET_RUNTIME",
        "PROJECT_IS_PRIVATE_TARGET",
        "PROJECT_TARGET_SOURCE_TYPE",
        "PROJECT_TARGET_SOURCE_TYPE_DISPLAY_VALUE",
        "PROJECT_TARGET_UPSTREAM_URL",
        "PROJECT_TARGET_FILE",
        "PROJECT_OWNER_EMAIL",
        "ISSUE_DELETED_AT",
        "PROJECT_DELETED_AT",
        "GROUP_DELETED_AT",
        "COMMIT_ID",
        "FILE_PATH",
        "CODE_REGION",
        "CODE_REGION_DISPLAY_VALUE",
        "ASSET_FINDING_ID",
        "ASSET_ID",
        "PARENT_ASSET_ID",
        "ASSET_NAME",
        "PARENT_ASSET_NAME",
        "ASSET_CLASS",
        "ASSET_TYPE",
        "ASSET_TAGS",
        "REPOSITORY_FRESHNESS",
        "ASSET_APPLICATION",
        "ASSET_OWNER",
        "ASSET_CATEGORY",
        "ASSET_CATALOG_NAME",
        "ASSET_LIFECYCLE",
        "JIRA_ISSUES",
        "HAS_JIRA_ISSUE_ASSIGNED",
        "LATEST_JIRA_ISSUE",
        "UPDATED_AT",
    ]


# ============================================================
# Snyk Export API
# ============================================================

def initiate_export(
    group_id: str,
    api_version: str,
    updated_from: str,
    updated_to: Optional[str] = None,
    org_ids: Optional[List[str]] = None,
    severities: Optional[List[str]] = None,
    statuses: Optional[List[str]] = None,
    include_deleted: bool = False,
    include_deactivated: bool = False,
    allowed_project_types: Optional[List[str]] = None,
) -> str:
    params = {
        "version": api_version,
        "include_deleted": str(include_deleted).lower(),
        "include_deactivated": str(include_deactivated).lower(),
    }

    filters: Dict[str, Any] = {
        "updated": {"from": updated_from},
    }

    if updated_to:
        filters["updated"]["to"] = updated_to

    if statuses:
        filters["issue_status"] = statuses

    if org_ids:
        filters["orgs"] = org_ids

    if severities:
        filters["issue_severity"] = severities

    if allowed_project_types:
        filters["project_type"] = allowed_project_types

    payload = {
        "data": {
            "type": "resource",
            "attributes": {
                "formats": ["csv"],
                "dataset": "issues",
                "destination": {"type": "snyk"},
                "columns": export_columns(),
                "filters": filters,
                "url_expiration_seconds": 3600,
            },
        }
    }

    url = f"{REST_BASE_URL}/groups/{group_id}/export"

    print("[export] request filters:")
    print(json.dumps(filters, indent=2))

    resp = requests.post(
        url,
        headers=REST_HEADERS,
        params=params,
        json=payload,
        timeout=60,
    )

    resp.raise_for_status()
    return resp.json()["data"]["id"]


def poll_export(
    group_id: str,
    export_id: str,
    api_version: str,
    poll_seconds: int = 5,
    max_minutes: int = 60,
) -> None:
    url = f"{REST_BASE_URL}/groups/{group_id}/jobs/export/{export_id}"
    params = {"version": api_version}
    max_attempts = int((max_minutes * 60) / poll_seconds)

    for attempt in range(1, max_attempts + 1):
        resp = requests.get(url, headers=REST_HEADERS, params=params, timeout=60)

        if resp.status_code == 404:
            print(f"[export] poll {attempt}, status=404_NOT_READY")
            time.sleep(poll_seconds)
            continue

        resp.raise_for_status()

        status = resp.json()["data"]["attributes"]["status"]
        print(f"[export] poll {attempt}, status={status}")

        if status == "FINISHED":
            return

        if status == "ERROR":
            raise RuntimeError(f"Export failed with status=ERROR: {resp.text}")

        time.sleep(poll_seconds)

    raise TimeoutError("Export did not finish before timeout")


def fetch_export_results(
    group_id: str,
    export_id: str,
    api_version: str,
) -> List[Dict[str, Any]]:
    url = f"{REST_BASE_URL}/groups/{group_id}/export/{export_id}"
    params = {"version": api_version}

    resp = requests.get(url, headers=REST_HEADERS, params=params, timeout=60)
    resp.raise_for_status()

    attributes = resp.json()["data"]["attributes"]
    results = attributes.get("results", [])

    print(f"[export] results returned={len(results)}")

    return results


def download_export_csvs(
    results: List[Dict[str, Any]],
    export_output_csv: str,
    keep_parts: bool = False,
) -> pd.DataFrame:
    timestamp = timestamp_compact()
    dfs = []

    if not results:
        print("[export] No CSV parts returned by export.")
        print("[export] This usually means the export completed but matched zero rows.")
        print("[export] Try loosening: --severity, --statuses, --org-id, --project-types, --updated-from.")
        return pd.DataFrame(columns=export_columns())

    for idx, item in enumerate(results, start=1):
        part_name = f"export_part_{idx}_{timestamp}.csv"
        url = item["url"]

        print(f"[export] downloading part {idx}")

        resp = requests.get(url, timeout=300)
        resp.raise_for_status()

        with open(part_name, "wb") as f:
            f.write(resp.content)

        dfs.append(pd.read_csv(part_name))

        if not keep_parts:
            os.remove(part_name)

    df = pd.concat(dfs, ignore_index=True)
    df.to_csv(export_output_csv, index=False)

    print(f"[export] wrote combined CSV, {export_output_csv}, rows={len(df)}")

    return df


# ============================================================
# Jira Cloud API
# ============================================================

def jira_auth() -> Tuple[str, str]:
    if not JIRA_EMAIL or not JIRA_API_TOKEN:
        raise EnvironmentError("JIRA_EMAIL and JIRA_API_TOKEN are required")

    return (JIRA_EMAIL, JIRA_API_TOKEN)


def jira_search_existing(project_key: str) -> Dict[str, Dict[str, Any]]:
    # Loads all snyk-labeled tickets into memory upfront so the main loop
    # can resolve existing tickets with a dict lookup instead of a Jira API call per row
    if not JIRA_BASE_URL:
        raise EnvironmentError("JIRA_BASE_URL is required")

    # /rest/api/3/search/jql uses cursor-based pagination via nextPageToken, not startAt
    url = f"{JIRA_BASE_URL.rstrip('/')}/rest/api/3/search/jql"
    max_results = 100
    issue_map: Dict[str, Dict[str, Any]] = {}
    next_page_token = None

    while True:
        params = {
            "jql": f"project={project_key} AND labels=snyk",
            "maxResults": max_results,
            "fields": "summary,labels,status",
        }
        if next_page_token:
            params["nextPageToken"] = next_page_token

        resp = requests.get(url, auth=jira_auth(), headers=JIRA_HEADERS, params=params, timeout=60)
        resp.raise_for_status()
        data = resp.json()

        issues = data.get("issues", [])

        for issue in issues:
            key = issue.get("key")
            fields = issue.get("fields", {}) or {}
            labels = fields.get("labels", []) or []

            issue_map[key] = {
                "key": key,
                "summary": fields.get("summary", ""),
                "labels": labels,
                "status": ((fields.get("status") or {}).get("name") or "").strip(),
            }

        if data.get("isLast", True) or not issues:
            break

        next_page_token = data.get("nextPageToken")
        if not next_page_token:
            break

    return issue_map


def jira_instance_label_index(
    issue_map: Dict[str, Dict[str, Any]]
) -> Dict[str, List[str]]:
    # Inverted index: snyk-instance-{hash} → [JIRA-123, ...] for O(1) dedup lookups.
    # A list per label handles the edge case of duplicate tickets for the same Snyk issue.
    out: Dict[str, List[str]] = {}

    for issue_key, issue in issue_map.items():
        for label in issue.get("labels", []):
            if label.startswith(INSTANCE_LABEL_PREFIX):
                out.setdefault(label, []).append(issue_key)

    return out


def jira_update_labels(
    issue_key: str,
    existing_labels: List[str],
    desired_managed_labels: List[str],
) -> requests.Response:
    if not JIRA_BASE_URL:
        raise EnvironmentError("JIRA_BASE_URL is required")

    # Drop all existing snyk-* labels and replace wholesale — avoids stale
    # snyk-sync-status-open persisting alongside snyk-sync-status-resolved
    unmanaged_labels = []

    for label in existing_labels:
        if label == "snyk" or label.startswith("snyk-"):
            continue
        unmanaged_labels.append(label)

    final_labels = unmanaged_labels + desired_managed_labels
    final_labels = list(dict.fromkeys(final_labels))

    url = f"{JIRA_BASE_URL.rstrip('/')}/rest/api/3/issue/{issue_key}"

    body = {
        "fields": {
            "labels": final_labels,
        }
    }

    return requests.put(
        url,
        auth=jira_auth(),
        headers=JIRA_HEADERS,
        json=body,
        timeout=60,
    )


# ============================================================
# Jira via Snyk API
# ============================================================

def create_jira_issue_via_snyk(
    org_id: str,
    project_id: str,
    problem_id: str,
    summary: str,
    description: str,
    labels: List[str],
    no_custom_fields: bool = False,
    jira_project_key: Optional[str] = None,
    jira_issue_type: Optional[str] = None,
) -> requests.Response:
    url = f"{V1_BASE_URL}/org/{org_id}/project/{project_id}/issue/{problem_id}/jira-issue"

    if no_custom_fields:
        body = {}
    else:
        fields: Dict[str, Any] = {
            "summary": summary,
            "description": description,
            "labels": labels,
        }

        if jira_project_key:
            fields["project"] = {"key": jira_project_key}

        if jira_issue_type:
            fields["issuetype"] = {"name": jira_issue_type}

        body = {"fields": fields}

    return requests.post(url, headers=V1_HEADERS, json=body, timeout=60)


# ============================================================
# Action pipeline
# ============================================================

def filter_rows(
    df: pd.DataFrame,
    org_ids: Optional[List[str]] = None,
    severities: Optional[List[str]] = None,
    statuses: Optional[List[str]] = None,
    allowed_project_types: Optional[List[str]] = None,
) -> pd.DataFrame:
    out = df.copy()

    if out.empty:
        return out

    out = out[~out.apply(is_deleted, axis=1)]

    if statuses:
        allowed_statuses = {s.strip().lower() for s in statuses}
        out = out[out["ISSUE_STATUS"].astype(str).str.lower().isin(allowed_statuses)]

    if org_ids:
        allowed = {o.strip() for o in org_ids}
        out = out[out["ORG_PUBLIC_ID"].astype(str).isin(allowed)]

    if severities:
        allowed_sevs = {s.strip().lower() for s in severities}
        out = out[out["ISSUE_SEVERITY"].astype(str).str.lower().isin(allowed_sevs)]

    if allowed_project_types:
        allowed_types = {x.strip() for x in allowed_project_types}
        out = out[out["PROJECT_TYPE"].astype(str).isin(allowed_types)]

    return out


def write_log(log_rows: List[Dict[str, Any]], log_csv: str) -> None:
    if not log_rows:
        with open(log_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["TIMESTAMP", "ACTION", "REASON"])
        return

    keys = list(log_rows[0].keys())

    with open(log_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(log_rows)


def process_rows(
    df: pd.DataFrame,
    dry_run: bool,
    limit: Optional[int],
    no_custom_fields: bool,
    jira_project_key: str,
    jira_issue_type: Optional[str],
    log_csv: str,
    introduced_after: Optional[str] = None,
) -> None:
    log_rows: List[Dict[str, Any]] = []
    create_attempts = 0
    create_success = 0
    update_attempts = 0
    update_success = 0
    skipped_duplicate_in_run = 0
    skipped_missing_jira_for_non_open = 0
    skipped_introduced_before_cutoff = 0

    if df.empty:
        print("[process] No rows to process after filtering.")
        write_log(log_rows, log_csv)
        print(f"[process] Action log: {log_csv}")
        return

    severity_rank = {
        "critical": 1,
        "high": 2,
        "medium": 3,
        "low": 4,
    }

    if "ISSUE_SEVERITY" in df.columns:
        df = df.copy()
        df["SEV_RANK"] = (
            df["ISSUE_SEVERITY"]
            .astype(str)
            .str.lower()
            .map(severity_rank)
            .fillna(99)
        )
        df = df.sort_values(by=["SEV_RANK", "UPDATED_AT"], ascending=[True, True])

    print("[jira] loading existing Jira issues by label")
    jira_issues = jira_search_existing(jira_project_key)
    jira_instance_index = jira_instance_label_index(jira_issues)

    print(
        f"[jira] indexed Jira issues={len(jira_issues)} "
        f"instance_labels={len(jira_instance_index)}"
    )

    # Guards against the same org+project+problem appearing multiple times in one export
    seen_keys: Set[str] = set()

    for _, row in df.iterrows():
        ts = now_utc_str()

        org_id = str(row.get("ORG_PUBLIC_ID", "")).strip()
        project_id = str(row.get("PROJECT_PUBLIC_ID", "")).strip()
        problem_id = str(row.get("PROBLEM_ID", "")).strip()
        project_name = str(row.get("PROJECT_NAME", "")).strip()
        severity = str(row.get("ISSUE_SEVERITY", "")).strip()
        issue_status = str(row.get("ISSUE_STATUS", "")).strip().lower()
        title = str(row.get("PROBLEM_TITLE", "")).strip()

        base_log = {
            "TIMESTAMP": ts,
            "ORG_PUBLIC_ID": org_id,
            "ORG_SLUG": str(row.get("ORG_SLUG", "")).strip(),
            "PROJECT_PUBLIC_ID": project_id,
            "PROJECT_NAME": project_name,
            "PROBLEM_ID": problem_id,
            "PROBLEM_TITLE": title,
            "ISSUE_SEVERITY": severity,
            "ISSUE_STATUS": issue_status,
            "PROJECT_TYPE": str(row.get("PROJECT_TYPE", "")).strip(),
            "LATEST_JIRA_ISSUE": str(row.get("LATEST_JIRA_ISSUE", "")).strip(),
            "JIRA_ISSUES": str(row.get("JIRA_ISSUES", "")).strip(),
            "ISSUE_URL": str(row.get("ISSUE_URL", "")).strip(),
            "PROJECT_URL": str(row.get("PROJECT_URL", "")).strip(),
        }

        if blank(org_id) or blank(project_id) or blank(problem_id):
            log_rows.append(
                {
                    **base_log,
                    "ACTION": "SKIP",
                    "REASON": "MISSING_REQUIRED_IDS",
                    "API_STATUS_CODE": "",
                    "JIRA_KEY": "",
                    "API_RESPONSE_SNIPPET": "",
                }
            )
            continue

        dedupe_key = dedupe_key_to_str(make_dedupe_key(row))

        if dedupe_key in seen_keys:
            skipped_duplicate_in_run += 1
            log_rows.append(
                {
                    **base_log,
                    "ACTION": "SKIP",
                    "REASON": "DUPLICATE_IN_RUN",
                    "API_STATUS_CODE": "",
                    "JIRA_KEY": "",
                    "API_RESPONSE_SNIPPET": "",
                }
            )
            continue

        seen_keys.add(dedupe_key)

        desired_labels = build_labels(row)
        instance_label = build_instance_label(row)

        existing_keys: List[str] = []

        for jira_key in jira_instance_index.get(instance_label, []):
            if jira_key not in existing_keys:
                existing_keys.append(jira_key)

        # Fallback for older tickets that existed before instance labels.
        for jira_key in parse_jira_keys_from_row(row):
            if jira_key in jira_issues and jira_key not in existing_keys:
                existing_keys.append(jira_key)

        if (
            issue_status == "open"
            and not existing_keys
            and limit is not None
            and create_attempts >= limit
        ):
            log_rows.append(
                {
                    **base_log,
                    "ACTION": "SKIP",
                    "REASON": "LIMIT_REACHED",
                    "API_STATUS_CODE": "",
                    "JIRA_KEY": "",
                    "API_RESPONSE_SNIPPET": "",
                }
            )
            continue

        if existing_keys:
            for jira_key in existing_keys:
                existing_issue = jira_issues.get(jira_key, {"labels": []})
                existing_labels = existing_issue.get("labels", []) or []

                if dry_run:
                    update_attempts += 1
                    log_rows.append(
                        {
                            **base_log,
                            "ACTION": "WOULD_UPDATE",
                            "REASON": "DRY_RUN_SYNC_LABELS",
                            "API_STATUS_CODE": "",
                            "JIRA_KEY": jira_key,
                            "API_RESPONSE_SNIPPET": ",".join(desired_labels),
                        }
                    )
                    continue

                update_attempts += 1

                try:
                    resp = jira_update_labels(
                        issue_key=jira_key,
                        existing_labels=existing_labels,
                        desired_managed_labels=desired_labels,
                    )

                    snippet = resp.text[:500].replace("\n", " ").replace("\r", " ")

                    if resp.ok:
                        update_success += 1

                        jira_issues[jira_key]["labels"] = list(
                            dict.fromkeys(
                                [
                                    l
                                    for l in existing_labels
                                    if not (l == "snyk" or l.startswith("snyk-"))
                                ]
                                + desired_labels
                            )
                        )

                        jira_instance_index.setdefault(instance_label, [])

                        if jira_key not in jira_instance_index[instance_label]:
                            jira_instance_index[instance_label].append(jira_key)

                        log_rows.append(
                            {
                                **base_log,
                                "ACTION": "UPDATED",
                                "REASON": "SYNCED_JIRA_LABELS",
                                "API_STATUS_CODE": resp.status_code,
                                "JIRA_KEY": jira_key,
                                "API_RESPONSE_SNIPPET": snippet,
                            }
                        )
                    else:
                        log_rows.append(
                            {
                                **base_log,
                                "ACTION": "ERROR",
                                "REASON": "UPDATE_FAILED",
                                "API_STATUS_CODE": resp.status_code,
                                "JIRA_KEY": jira_key,
                                "API_RESPONSE_SNIPPET": snippet,
                            }
                        )

                except Exception as e:
                    log_rows.append(
                        {
                            **base_log,
                            "ACTION": "ERROR",
                            "REASON": "UPDATE_EXCEPTION",
                            "API_STATUS_CODE": "",
                            "JIRA_KEY": jira_key,
                            "API_RESPONSE_SNIPPET": str(e)[:500],
                        }
                    )

            continue

        # Don't create tickets for issues that are already resolved/ignored in Snyk with no Jira record — nothing useful to track
        if issue_status != "open":
            skipped_missing_jira_for_non_open += 1
            log_rows.append(
                {
                    **base_log,
                    "ACTION": "SKIP",
                    "REASON": "NO_EXISTING_JIRA_FOR_NON_OPEN_STATUS",
                    "API_STATUS_CODE": "",
                    "JIRA_KEY": "",
                    "API_RESPONSE_SNIPPET": "",
                }
            )
            continue

        # Only gate NEW ticket creation by FIRST_INTRODUCED.
        # Existing Jira tickets are handled above and will still sync labels/status.
        if not is_introduced_on_or_after(row, introduced_after):
            skipped_introduced_before_cutoff += 1
            log_rows.append(
                {
                    **base_log,
                    "ACTION": "SKIP",
                    "REASON": "INTRODUCED_BEFORE_CUTOFF",
                    "API_STATUS_CODE": "",
                    "JIRA_KEY": "",
                    "API_RESPONSE_SNIPPET": str(row.get("FIRST_INTRODUCED", "")),
                }
            )
            continue

        summary = build_summary(row)
        description = build_description(row)

        if dry_run:
            create_attempts += 1
            log_rows.append(
                {
                    **base_log,
                    "ACTION": "WOULD_CREATE",
                    "REASON": "DRY_RUN_CREATE_OPEN_ONLY",
                    "API_STATUS_CODE": "",
                    "JIRA_KEY": "",
                    "API_RESPONSE_SNIPPET": summary,
                }
            )
            continue

        create_attempts += 1

        try:
            resp = create_jira_issue_via_snyk(
                org_id=org_id,
                project_id=project_id,
                problem_id=problem_id,
                summary=summary,
                description=description,
                labels=desired_labels,
                no_custom_fields=no_custom_fields,
                jira_project_key=jira_project_key,
                jira_issue_type=jira_issue_type,
            )

            snippet = resp.text[:500].replace("\n", " ").replace("\r", " ")
            jira_key = ""

            if resp.ok:
                create_success += 1

                try:
                    payload = resp.json()
                    jira_key = payload.get("jiraIssue", {}).get("key", "")
                except Exception:
                    pass

                if jira_key:
                    jira_issues[jira_key] = {
                        "key": jira_key,
                        "summary": summary,
                        "labels": desired_labels,
                        "status": "",
                    }

                    jira_instance_index.setdefault(instance_label, [])

                    if jira_key not in jira_instance_index[instance_label]:
                        jira_instance_index[instance_label].append(jira_key)

                log_rows.append(
                    {
                        **base_log,
                        "ACTION": "CREATED",
                        "REASON": "CREATED_OPEN_ISSUE_VIA_SNYK_API",
                        "API_STATUS_CODE": resp.status_code,
                        "JIRA_KEY": jira_key,
                        "API_RESPONSE_SNIPPET": snippet,
                    }
                )
            else:
                log_rows.append(
                    {
                        **base_log,
                        "ACTION": "ERROR",
                        "REASON": "CREATE_FAILED",
                        "API_STATUS_CODE": resp.status_code,
                        "JIRA_KEY": "",
                        "API_RESPONSE_SNIPPET": snippet,
                    }
                )

        except Exception as e:
            log_rows.append(
                {
                    **base_log,
                    "ACTION": "ERROR",
                    "REASON": "CREATE_EXCEPTION",
                    "API_STATUS_CODE": "",
                    "JIRA_KEY": "",
                    "API_RESPONSE_SNIPPET": str(e)[:500],
                }
            )

    write_log(log_rows, log_csv)

    print("")
    print("=== Summary ===")
    print(f"Rows considered: {len(df)}")
    print(f"Skipped duplicate in run: {skipped_duplicate_in_run}")
    print(f"Skipped non-open issues without Jira ticket: {skipped_missing_jira_for_non_open}")
    print(f"Skipped issues introduced before cutoff: {skipped_introduced_before_cutoff}")
    print(f"Create attempts or would-create: {create_attempts}")
    print(f"Created successfully: {create_success}")
    print(f"Update attempts or would-update: {update_attempts}")
    print(f"Updated successfully: {update_success}")
    print(f"Action log: {log_csv}")


# ============================================================
# CLI
# ============================================================

def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Sync Snyk Export API issues into Jira, create open issues, "
            "and sync lifecycle labels for Jira Automation"
        )
    )

    parser.add_argument("--group-id", default=SNYK_GROUP_ID, help="Snyk Group ID")
    parser.add_argument(
        "--export-api-version",
        default=DEFAULT_EXPORT_API_VERSION,
        help="Snyk REST Export API version",
    )
    parser.add_argument(
        "--updated-from",
        default=DEFAULT_EXPORT_UPDATED_FROM,
        help="Export updated.from timestamp",
    )
    parser.add_argument(
        "--updated-to",
        default=now_utc_str(),
        help="Export updated.to timestamp, defaults to now",
    )
    parser.add_argument(
        "--introduced-after",
        default=None,
        help=(
            "Only create NEW Jira tickets for issues first introduced on or after this timestamp. "
            "Existing Jira-linked issues still sync. Example: 2026-04-29T00:00:00Z"
        ),
    )
    parser.add_argument(
        "--org-id",
        action="append",
        help="Limit to one or more org IDs. Repeat flag for multiple orgs.",
    )
    parser.add_argument(
        "--severity",
        default="critical,high",
        help="Comma-separated severity filter, ex: critical,high",
    )
    parser.add_argument(
        "--statuses",
        default=DEFAULT_SYNC_STATUSES,
        help="Comma-separated Snyk statuses to sync, ex: open,resolved,ignored",
    )
    parser.add_argument(
        "--project-types",
        default="",
        help=(
            "Comma-separated allowed project types, ex: npm,sast. "
            "Default empty means do not filter by project type."
        ),
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Max number of creates for OPEN issues",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Do not create or update Jira issues, only log what would happen",
    )
    parser.add_argument(
        "--no-custom-fields",
        action="store_true",
        help="Send empty body to Snyk Jira create endpoint",
    )
    parser.add_argument(
        "--jira-project-key",
        required=True,
        help="Destination Jira project key, ex: JAIA",
    )
    parser.add_argument(
        "--jira-issue-type",
        default=None,
        help="Destination Jira issue type name, ex: Bug or Task",
    )
    parser.add_argument(
        "--include-deleted",
        action="store_true",
        help="Include deleted in export request, still filtered before sync",
    )
    parser.add_argument(
        "--include-deactivated",
        action="store_true",
        help="Include deactivated in export request",
    )
    parser.add_argument(
        "--export-output-csv",
        default=f"snyk_export_for_jira_{timestamp_compact()}.csv",
        help="Combined export CSV output path",
    )
    parser.add_argument(
        "--filtered-output-csv",
        default=f"snyk_filtered_for_jira_{timestamp_compact()}.csv",
        help="Filtered CSV output path",
    )
    parser.add_argument(
        "--action-log-csv",
        default=f"snyk_jira_action_log_{timestamp_compact()}.csv",
        help="Action log CSV output path",
    )
    parser.add_argument(
        "--keep-part-files",
        action="store_true",
        help="Keep intermediate downloaded export part files",
    )

    return parser.parse_args()


def main():
    if not SNYK_TOKEN:
        raise EnvironmentError("SNYK_TOKEN is required")

    if not JIRA_BASE_URL:
        raise EnvironmentError("JIRA_BASE_URL is required")

    if not JIRA_EMAIL or not JIRA_API_TOKEN:
        raise EnvironmentError("JIRA_EMAIL and JIRA_API_TOKEN are required")

    args = parse_args()

    if not args.group_id:
        raise EnvironmentError("--group-id or SNYK_GROUP_ID is required")

    severities = [s.strip().lower() for s in args.severity.split(",") if s.strip()]
    statuses = [s.strip().lower() for s in args.statuses.split(",") if s.strip()]
    org_ids = args.org_id if args.org_id else None

    allowed_project_types = (
        [x.strip() for x in args.project_types.split(",") if x.strip()]
        if args.project_types
        else None
    )

    print("[start] initiating export")

    # Filters are intentionally omitted from the export request and applied in-memory via filter_rows().
    # To push filtering server-side (reduces download size on large groups), pass the parsed args here.
    export_id = initiate_export(
    group_id=args.group_id,
    api_version=args.export_api_version,
    updated_from=args.updated_from,
    updated_to=args.updated_to,
    org_ids=None,
    severities=None,
    statuses=None,
    include_deleted=args.include_deleted,
    include_deactivated=args.include_deactivated,
    allowed_project_types=None,
)

    print(f"[export] export_id={export_id}")

    poll_export(args.group_id, export_id, args.export_api_version)

    results = fetch_export_results(args.group_id, export_id, args.export_api_version)

    df = download_export_csvs(
        results,
        args.export_output_csv,
        keep_parts=args.keep_part_files,
    )

    print("[filter] filtering export rows")

    filtered = filter_rows(
        df=df,
        org_ids=org_ids,
        severities=severities,
        statuses=statuses,
        allowed_project_types=allowed_project_types,
    )

    filtered.to_csv(args.filtered_output_csv, index=False)

    print(f"[filter] rows after filters={len(filtered)}")
    print(f"[filter] wrote filtered CSV, {args.filtered_output_csv}")

    process_rows(
        df=filtered,
        dry_run=args.dry_run,
        limit=args.limit,
        no_custom_fields=args.no_custom_fields,
        jira_project_key=args.jira_project_key,
        jira_issue_type=args.jira_issue_type,
        log_csv=args.action_log_csv,
        introduced_after=args.introduced_after,
    )


if __name__ == "__main__":
    main()