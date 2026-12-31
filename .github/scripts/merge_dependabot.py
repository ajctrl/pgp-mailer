"""Merge a verified Dependabot PR, refreshing its base and CI when necessary.

Executed from the base commit only. PR code runs in separate read-only CI jobs.
"""

import json
import os
import subprocess
import time


class MergeError(RuntimeError):
    pass


def gh(*args, token=None):
    env = os.environ.copy()
    env.pop("DEPENDABOT_UPDATE_TOKEN", None)
    if token is not None:
        env["GH_TOKEN"] = token
    return subprocess.check_output(["gh", *args], text=True, env=env).strip()


def verified_github_commit(commit):
    verification = (commit.get("commit") or {}).get("verification") or {}
    return ((commit.get("committer") or {}).get("login") == "web-flow"
            and verification.get("verified") is True)


def verified_refresh(repo, previous, expected, commit):
    parents = commit["parents"]
    if (len(parents) != 2 or parents[0]["sha"] != previous
            or not verified_github_commit(commit)):
        return False
    actual = parents[1]["sha"]
    # update-branch pins only the PR head. If main advanced before GitHub
    # merged it, the second parent must lie between the snapshot and main.
    if actual == expected:
        return True
    compare = f"repos/{repo}/compare"
    return (gh("api", f"{compare}/{expected}...{actual}", "--jq", ".status") == "ahead"
            and gh("api", f"{compare}/{actual}...main", "--jq", ".status") in ("identical", "ahead"))


class Merger:
    def __init__(self, pr, before_refresh=None):
        self.before_refresh = before_refresh
        self.repo = os.environ["GH_REPO"]
        self.url = pr["html_url"]
        self.head = pr["head"]["sha"]
        self.branch = pr["head"]["ref"]
        self.pull = f"repos/{self.repo}/pulls/{pr['number']}"

    def check_head(self):
        pr = json.loads(gh("api", self.pull))
        if (pr["state"] != "open" or pr["draft"] or pr["base"]["ref"] != "main"
                or pr["head"]["sha"] != self.head or pr["head"]["ref"] != self.branch):
            raise MergeError("PR was closed or changed by another actor; refusing to merge")
        return pr

    def base(self):
        return gh("api", f"repos/{self.repo}/git/ref/heads/main", "--jq", ".object.sha")

    def behind(self, base):
        status = gh("api", f"repos/{self.repo}/compare/{base}...{self.head}", "--jq", ".status")
        if status not in ("ahead", "identical", "behind", "diverged"):
            raise MergeError(f"Unexpected comparison status: {status}")
        return status in ("behind", "diverged")

    def refresh(self, base):
        update_token = os.environ.get("DEPENDABOT_UPDATE_TOKEN", "")
        if not update_token:
            raise MergeError("Set the DEPENDABOT_UPDATE_TOKEN Actions secret to refresh "
                             "PR branches and trigger required pull_request CI")
        self.check_head()
        old = self.head
        if self.before_refresh:
            self.before_refresh(old, base)
        gh("api", "--method", "PUT", self.pull + "/update-branch",
           "-f", f"expected_head_sha={old}", token=update_token)
        for _ in range(20):
            pr = json.loads(gh("api", self.pull))
            if pr["state"] != "open":
                raise MergeError("PR closed during branch update")
            if pr["head"]["sha"] != old:
                candidate = pr["head"]["sha"]
                # Use the repository commit API for the GitHub committer login.
                commit = json.loads(gh("api", f"repos/{self.repo}/commits/{candidate}"))
                if commit["sha"] != candidate or not verified_refresh(self.repo, old, base, commit):
                    raise MergeError("Could not verify the branch update commit")
                self.head = candidate
                return
            time.sleep(3)
        raise MergeError("Branch update did not complete")

    def latest_ci(self):
        runs = json.loads(gh("run", "list", "--workflow", "docker.yml", "--event", "pull_request",
                             "--branch", self.branch, "--limit", "20",
                             "--json", "databaseId,headSha,conclusion"))
        return next((r for r in runs if r["headSha"] == self.head), None)

    def wait_ci(self):
        for _ in range(40):
            run = self.latest_ci()
            if run:
                gh("run", "watch", str(run["databaseId"]), "--exit-status", "--interval", "15")
                return
            time.sleep(15)
        raise MergeError("No CI run found for the expected head")

    def run(self):
        for attempt in range(3):
            self.check_head()
            base = self.base()
            if self.behind(base):
                print(f"Refreshing PR against main (attempt {attempt + 1})", flush=True)
                self.refresh(base)
                # A dedicated token makes this update emit pull_request CI.
                # workflow_dispatch results do not satisfy required PR checks.
            self.wait_ci()
            self.check_head()
            if self.base() != base:
                continue
            try:
                # Strict required checks provide the atomic base guard if main
                # advances after the comparison above. Never use --admin.
                gh("pr", "merge", self.url, "--squash", "--match-head-commit", self.head)
            except subprocess.CalledProcessError:
                self.check_head()
                current = self.base()
                if current != base or self.behind(current):
                    continue
                raise
            # GITHUB_TOKEN merges also need an explicit publication dispatch.
            gh("workflow", "run", "docker.yml", "--ref", "main")
            return
        raise MergeError("main kept advancing; retry limit reached without merging")


if __name__ == "__main__":
    with open(os.environ["GITHUB_EVENT_PATH"]) as event:
        Merger(json.load(event)["pull_request"]).run()
