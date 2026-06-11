import os
import sys
import argparse
import requests
from typing import Dict, List

JIRA_BASE_URL = os.getenv("JIRA_BASE_URL", "").rstrip("/")
JIRA_EMAIL = os.getenv("JIRA_EMAIL")
JIRA_API_TOKEN = os.getenv("JIRA_API_TOKEN")

INSTANCE_LABEL_PREFIX = "snyk-instance-"

auth = (JIRA_EMAIL, JIRA_API_TOKEN)
headers = {"Accept": "application/json"}


def fetch_all_snyk_tickets(project_key: str) -> List[Dict]:
    # /rest/api/3/search/jql uses cursor-based pagination via nextPageToken, not startAt
    url = f"{JIRA_BASE_URL}/rest/api/3/search/jql"
    max_results = 100
    issues = []
    next_page_token = None

    while True:
        params = {
            "jql": f"project={project_key} AND labels=snyk",
            "maxResults": max_results,
            "fields": "summary,labels",
        }
        if next_page_token:
            params["nextPageToken"] = next_page_token

        resp = requests.get(url, auth=auth, headers=headers, params=params, timeout=60)
        resp.raise_for_status()
        data = resp.json()

        batch = data.get("issues", [])
        issues.extend(batch)

        print(f"[fetch] fetched {len(issues)} tickets so far")

        if data.get("isLast", True) or not batch:
            break

        next_page_token = data.get("nextPageToken")
        if not next_page_token:
            break

    return issues


def build_instance_index(issues: List[Dict]) -> Dict[str, List[str]]:
    index: Dict[str, List[str]] = {}

    for issue in issues:
        key = issue.get("key")
        labels = (issue.get("fields") or {}).get("labels") or []

        for label in labels:
            if label.startswith(INSTANCE_LABEL_PREFIX):
                index.setdefault(label, []).append(key)

    return index


def main():
    parser = argparse.ArgumentParser(description="Verify no duplicate snyk-instance-* labels across Jira tickets")
    parser.add_argument("--jira-project-key", required=True, help="Jira project key to check, e.g. SEC")
    args = parser.parse_args()

    if not JIRA_BASE_URL or not JIRA_EMAIL or not JIRA_API_TOKEN:
        raise SystemExit("Missing JIRA_BASE_URL, JIRA_EMAIL, or JIRA_API_TOKEN")

    print(f"[verify] checking project={args.jira_project_key}")

    issues = fetch_all_snyk_tickets(args.jira_project_key)
    print(f"[verify] total snyk tickets fetched: {len(issues)}")

    index = build_instance_index(issues)

    no_instance_label = [
        issue["key"] for issue in issues
        if not any(
            label.startswith(INSTANCE_LABEL_PREFIX)
            for label in ((issue.get("fields") or {}).get("labels") or [])
        )
    ]

    duplicates = {
        label: keys for label, keys in index.items()
        if len(keys) > 1
    }

    print("")
    print("=== Results ===")
    print(f"Total snyk tickets:            {len(issues)}")
    print(f"Unique instance labels:        {len(index)}")
    print(f"Tickets missing instance label: {len(no_instance_label)}")
    print(f"Duplicate instance labels:     {len(duplicates)}")

    if duplicates:
        print("")
        print("=== Duplicates ===")
        for label, keys in sorted(duplicates.items()):
            print(f"  {label}")
            for key in keys:
                print(f"    {key}")

    if no_instance_label:
        print("")
        print("=== Tickets missing snyk-instance-* label (pre-hash or manually created) ===")
        for key in no_instance_label:
            print(f"  {key}")

    print("")
    if duplicates:
        print("FAIL — duplicate tickets found. Use delete-jira-tickets.py to clean up, then re-run the sync.")
        sys.exit(1)
    else:
        print("OK — all snyk tickets have unique instance labels.")


if __name__ == "__main__":
    main()
