"""Recover startup failures from trusted main without executing PR code."""

import json
import os
import re
import subprocess

from merge_dependabot import Merger, MergeError, gh, verified_github_commit, verified_refresh


BOT = "dependabot[bot]"


def merge_run(repo, pr, head):
    runs = json.loads(gh("api", f"repos/{repo}/actions/workflows/dependabot-merge.yml/runs"
                         f"?event=pull_request_target&head_sha={head}"))["workflow_runs"]
    for run in runs:
        if run["head_sha"] != head or run["head_branch"] != pr["head"]["ref"]:
            continue
        if run["pull_requests"] and not any(p["number"] == pr["number"] for p in run["pull_requests"]):
            continue
        return run
    return None


def checkpoint(repo, number, run_id, old, base):
    # Persist intent before update-branch so an interrupted API call is recoverable.
    gh("api", f"repos/{repo}/check-runs", "-f", f"name=dependabot-refresh-{number}",
       "-f", f"head_sha={old}", "-f", f"external_id={run_id}:{base}",
       "-f", "status=completed", "-f", "conclusion=neutral")


def refresh_run_id(repo, number, previous, commit):
    name = f"dependabot-refresh-{number}"
    checks = json.loads(gh("api", f"repos/{repo}/commits/{previous}/check-runs"
                          f"?check_name={name}&app_id=15368&filter=all"))["check_runs"]
    for check in checks:
        run_id, _, base = (check["external_id"] or "").partition(":")
        if (check["app"]["slug"] == "github-actions" and check["name"] == name
                and check["head_sha"] == previous and check["conclusion"] == "neutral"
                and run_id.isdigit() and base and verified_refresh(repo, previous, base, commit)):
            return run_id
    return None


def verified_update(commit):
    # A scheduled event has no PR payload for fetch-metadata.
    if (len(commit["parents"]) != 1
            or (commit["author"] or {}).get("login") != BOT
            or not verified_github_commit(commit)):
        return False
    message = commit["commit"]["message"]
    _, _, trailer = message.rpartition("\n---\nupdated-dependencies:\n")
    metadata, end, _ = trailer.partition("\n...")
    if not end or not metadata.startswith("- dependency-name: "):
        return False
    entries = metadata.split("\n- dependency-name: ")
    return all(re.search(r"^  update-type: version-update:semver-(patch|minor|major)$",
                         entry, re.MULTILINE) for entry in entries)


def recover(repo, pr):
    if (pr["state"] != "open" or pr["draft"] or pr["base"]["ref"] != "main"
            or pr["user"]["login"] != BOT or (pr["head"]["repo"] or {}).get("full_name") != repo
            or not pr["head"]["ref"].startswith("dependabot/")):
        return
    number = pr["number"]
    commits = json.loads(gh("api", f"repos/{repo}/pulls/{number}/commits?per_page=100"))
    if not commits or commits[-1]["sha"] != pr["head"]["sha"] or not verified_update(commits[0]):
        return
    recorded_id = None
    for previous, current in zip(commits, commits[1:]):
        run_id = refresh_run_id(repo, number, previous["sha"], current)
        if not run_id or (recorded_id and recorded_id != run_id):
            return
        recorded_id = run_id
    run = merge_run(repo, pr, commits[0]["sha"])
    if not run or run["conclusion"] != "startup_failure" or run["actor"]["login"] != BOT:
        return
    # GitHub can drop the PR association after the branch advances. In that
    # case require the exact run ID saved while the association was present.
    if recorded_id:
        if str(run["id"]) != recorded_id:
            return
        # The token's synchronize event can fail before the merge job is skipped.
        latest = merge_run(repo, pr, pr["head"]["sha"])
        if latest and latest["conclusion"] not in ("skipped", "startup_failure"):
            return
    elif not run["pull_requests"]:
        return
    merger = Merger(pr, before_refresh=lambda old, base: checkpoint(repo, number, run["id"], old, base))
    ci = merger.latest_ci()
    if not ci or ci["conclusion"] != "success":
        print(f"Skipping #{pr['number']}: no successful CI for current head")
        return
    print(f"Recovering #{pr['number']} at {merger.head}", flush=True)
    merger.run()


def main():
    repo = os.environ["GH_REPO"]
    pages = json.loads(gh("api", "--paginate", "--slurp",
                          f"repos/{repo}/pulls?state=open&base=main&per_page=100"))
    failed = []
    for page in pages:
        for pr in page:
            try:
                recover(repo, pr)
            except (MergeError, subprocess.CalledProcessError) as exc:
                print(f"::error::Recovery failed for #{pr['number']}: {exc}")
                failed.append(pr["number"])
    if failed:
        raise SystemExit(f"Failed to recover PRs: {failed}")


if __name__ == "__main__":
    main()
