import os
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

JIRA_BASE_URL = os.getenv("JIRA_BASE_URL", "").rstrip("/")
JIRA_EMAIL = os.getenv("JIRA_EMAIL")
JIRA_API_TOKEN = os.getenv("JIRA_API_TOKEN")

PROJECT_KEY = os.getenv("JIRA_PROJECT_KEY")
if not PROJECT_KEY:
    raise SystemExit("Missing JIRA_PROJECT_KEY")

JQL = f'project = {PROJECT_KEY} AND labels = snyk'

auth = (JIRA_EMAIL, JIRA_API_TOKEN)
headers = {"Accept": "application/json"}

if not JIRA_BASE_URL or not JIRA_EMAIL or not JIRA_API_TOKEN:
    raise SystemExit("Missing JIRA_BASE_URL, JIRA_EMAIL, or JIRA_API_TOKEN")

def search_issues():
    issues = []
    next_page_token = None

    while True:
        params = {
            "jql": JQL,
            "maxResults": 100,
            "fields": "key,summary",
        }
        if next_page_token:
            params["nextPageToken"] = next_page_token

        resp = requests.get(
            f"{JIRA_BASE_URL}/rest/api/3/search/jql",
            auth=auth,
            headers=headers,
            params=params,
            timeout=60,
        )
        resp.raise_for_status()
        data = resp.json()

        batch = data.get("issues", [])
        issues.extend(batch)

        if data.get("isLast", True) or not batch:
            break

        next_page_token = data.get("nextPageToken")
        if not next_page_token:
            break

    return issues

def delete_issue(issue):
    key = issue["key"]
    summary = issue["fields"].get("summary", "")
    resp = requests.delete(
        f"{JIRA_BASE_URL}/rest/api/3/issue/{key}",
        auth=auth,
        timeout=60,
    )
    if resp.status_code == 204:
        print(f"Deleted {key}: {summary}")
    else:
        print(f"Failed {key}: {resp.status_code} {resp.text[:200]}")
    return key, resp.status_code


issues = search_issues()
print(f"Found {len(issues)} issues matching: {JQL}")

# 5 workers is conservative — increase to 10 if it's still too slow, back off if you see 429s
with ThreadPoolExecutor(max_workers=5) as executor:
    futures = {executor.submit(delete_issue, issue): issue for issue in issues}
    for future in as_completed(futures):
        future.result()