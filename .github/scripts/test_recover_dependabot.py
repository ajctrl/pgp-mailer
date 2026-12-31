import json
import os
import unittest
from unittest.mock import patch

import recover_dependabot as recovery
from test_merge_dependabot import GitHub


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.github = GitHub()
        self.repo = "example/repo"
        self.pr = self.github.pr()
        self.pr["user"] = {"login": "dependabot[bot]"}
        self.pr["head"]["repo"] = {"full_name": self.repo}
        self.run_info = {
            "id": 42, "actor": {"login": "dependabot[bot]"}, "conclusion": "startup_failure",
            "head_sha": "head0", "head_branch": "dependabot/test", "pull_requests": [{"number": 2}],
        }
        self.commit = {
            "sha": "head0", "author": {"login": "dependabot[bot]"},
            "committer": {"login": "web-flow"}, "parents": [{"sha": "base0"}],
            "commit": {"verification": {"verified": True}, "message": (
                "bump group\n\n---\nupdated-dependencies:\n"
                "- dependency-name: first\n  update-type: version-update:semver-patch\n"
                "- dependency-name: second\n  update-type: version-update:semver-minor\n...\n"
            )},
        }
        self.advance_on_update = None
        self.comparisons = {}
        self.checks = []
        self.runs = [self.run_info]
        self.commits = [self.commit]
        self.ci = [{"headSha": "head0", "conclusion": "success", "databaseId": "head0"}]

    def api(self, *args, token=None):
        if args[:3] == ("api", "--paginate", "--slurp"):
            return json.dumps([[], [self.pr]])
        if "dependabot-merge.yml/runs?" in args[1]:
            self.assertIn("event=pull_request_target&head_sha=", args[1])
            head = args[1].split("head_sha=")[1]
            return json.dumps({"workflow_runs": [r for r in self.runs if r["head_sha"] == head]})
        if args[:2] == ("api", "repos/example/repo/check-runs"):
            check = dict(field.split("=", 1) for field in args[3::2])
            self.assertEqual(check["head_sha"], self.github.head)
            self.checks.append(dict(check, app={"slug": "github-actions"}))
            return "{}"
        if "/check-runs?" in args[1]:
            return json.dumps({"check_runs": self.checks})
        if "/pulls/2/commits?" in args[1]:
            return json.dumps(self.commits)
        if args[:3] == ("api", "--method", "PUT") and self.advance_on_update:
            self.github.base = self.advance_on_update
        if args[0] == "api" and "/compare/" in args[1]:
            comparison = args[1].split("/compare/")[1]
            if not comparison.endswith("..." + self.github.head):
                return self.comparisons.get(comparison, "diverged")
        if args[:2] == ("run", "list"):
            return json.dumps(self.ci)
        return self.github(*args, token=token)

    def check_recovery(self, expected=0, updates=0):
        with (patch.dict(os.environ, GH_REPO=self.repo, DEPENDABOT_UPDATE_TOKEN="dedicated-update-token"),
              patch("merge_dependabot.time.sleep"),
              patch.object(recovery, "gh", self.api),
              patch("merge_dependabot.gh", self.api),
              patch("builtins.print")):
            recovery.main()
        self.assertEqual(self.github.merges, expected)
        self.assertEqual(self.github.updates, updates)
        self.assertEqual(sum(c[:2] == ("workflow", "run") for c in self.github.calls), expected)

    def test_reuses_validation_merge_and_publication(self):
        self.check_recovery(1)
        self.assertEqual(self.github.validated, ["head0"])

    def interrupt_after_refresh(self):
        self.github.base = f"base{self.github.updates + 1}"
        recorded_base = self.github.base
        # The new CI run is not visible until after wait_ci times out.
        with self.assertRaisesRegex(SystemExit, "Failed to recover"):
            self.check_recovery()
        self.assertEqual(self.github.merges, 0)
        self.assertEqual(self.checks[-1]["external_id"], f"42:{recorded_base}")
        head = self.github.head
        self.pr["head"]["sha"] = head
        self.commits.append({
            "sha": head, "committer": {"login": "web-flow"},
            "parents": [{"sha": self.github.previous_head}, {"sha": self.github.base}],
            "commit": {"verification": {"verified": True}},
        })
        self.run_info["pull_requests"] = []
        self.runs.insert(0, dict(self.run_info, id=100 + self.github.updates,
                                head_sha=head, conclusion="skipped", pull_requests=[{"number": 2}]))
        self.ci.insert(0, {"headSha": head, "conclusion": "success", "databaseId": head})

    def test_checkpoint_failure_prevents_refresh(self):
        self.github.base = "base1"
        with patch.object(recovery, "checkpoint", side_effect=recovery.MergeError("write failed")):
            with self.assertRaises(SystemExit):
                self.check_recovery()
        self.assertEqual(self.github.updates, 0)
        self.assertEqual(self.github.merges, 0)

    def test_resumes_after_ci_timeout_on_refreshed_head(self):
        self.interrupt_after_refresh()
        self.check_recovery(1, updates=1)
        self.assertEqual(self.github.validated, ["head1"])

    def test_resumes_after_second_startup_failure(self):
        self.interrupt_after_refresh()
        self.runs[0].update(actor={"login": "updater"}, conclusion="startup_failure")
        self.check_recovery(1, updates=1)

    def test_resumes_when_main_advances_during_update(self):
        self.advance_on_update = "base2"
        self.comparisons = {"base1...base2": "ahead", "base2...main": "identical"}
        self.interrupt_after_refresh()
        self.check_recovery(1, updates=1)
        self.assertEqual(self.github.validated, ["head1"])

    def test_main_advances_again_before_resume(self):
        self.advance_on_update = "base2"
        self.comparisons = {"base1...base2": "ahead", "base2...main": "identical"}
        self.interrupt_after_refresh()
        self.github.base = "base3"
        self.advance_on_update = None
        self.comparisons["base2...main"] = "ahead"
        self.ci.append({"headSha": "head2", "conclusion": "success", "databaseId": "head2"})
        self.check_recovery(1, updates=2)
        self.assertEqual(self.github.validated, ["head2"])

    def test_resume_rejects_unrelated_merge_parent(self):
        self.interrupt_after_refresh()
        self.commits[-1]["parents"][1]["sha"] = "other"
        for first, second in (("ahead", "diverged"), ("behind", "ahead"), ("diverged", "ahead")):
            self.comparisons = {"base1...other": first, "other...main": second}
            self.check_recovery(updates=1)

    def test_resumes_multiple_refreshes(self):
        self.interrupt_after_refresh()
        self.interrupt_after_refresh()
        self.check_recovery(1, updates=2)
        self.assertEqual(self.github.validated, ["head2"])

    def test_resume_requires_current_ci_and_uncancelled_run(self):
        self.interrupt_after_refresh()
        self.ci[0]["conclusion"] = "failure"
        self.check_recovery(updates=1)
        self.ci[0]["conclusion"] = "success"
        for conclusion in ("failure", "success", None, "cancelled"):
            self.runs[0]["conclusion"] = conclusion
            self.check_recovery(updates=1)
        self.runs[0]["pull_requests"] = []
        self.check_recovery(updates=1)

    def test_resume_rejects_unrecorded_or_untrusted_refresh(self):
        self.interrupt_after_refresh()
        original = self.checks[0]
        for change in ({"app": {"slug": "other"}}, {"external_id": "42:other"},
                       {"external_id": "11:base1"}, {"head_sha": "other"},
                       {"name": "dependabot-refresh-3"}):
            self.checks = [dict(original, **change)]
            self.check_recovery(updates=1)
        self.checks = []
        self.check_recovery(updates=1)
        self.checks = [original]
        self.commits[-1]["committer"] = {"login": "human"}
        self.check_recovery(updates=1)
        self.commits[-1]["committer"] = {"login": "web-flow"}
        self.commits[-1]["commit"]["verification"]["verified"] = False
        self.check_recovery(updates=1)

    def test_rechecks_pr_before_mutation(self):
        for change in ({"draft": True}, {"base": {"ref": "other"}}):
            current = dict(self.github.pr(), **change)
            with patch.object(self.github, "pr", return_value=current), self.assertRaises(SystemExit):
                self.check_recovery()
        self.assertEqual(self.github.merges, 0)
        self.assertEqual(self.github.updates, 0)

    def test_only_latest_startup_failure(self):
        for conclusion in ("cancelled", "failure", "success", None):
            self.runs = [dict(self.run_info, conclusion=conclusion), self.run_info]
            self.check_recovery()
        self.runs = []
        self.check_recovery()

    def test_wrong_actor_head_or_pr(self):
        for change in ({"actor": {"login": "human"}}, {"head_sha": "old"},
                       {"pull_requests": []}, {"pull_requests": [{"number": 3}]}, {"head_branch": "other"}):
            self.runs = [dict(self.run_info, **change)]
            self.check_recovery()

    def test_ineligible_pr(self):
        original = self.pr
        for change in ({"state": "closed"}, {"draft": True}, {"base": {"ref": "dev"}},
                       {"user": {"login": "human"}},
                       {"head": dict(original["head"], repo={"full_name": "fork/repo"})}):
            self.pr = dict(original, **change)
            self.check_recovery()

    def test_rejects_unverified_or_changed_commits(self):
        for change in ({"sha": "other"}, {"author": None}, {"committer": {"login": "human"}},
                       {"parents": [{}, {}]}):
            self.commits = [dict(self.commit, **change)]
            self.check_recovery()
        self.commits = [self.commit, self.commit]
        self.check_recovery()
        self.commits = [self.commit]
        self.commit["commit"]["verification"]["verified"] = False
        self.check_recovery()

    def test_unclassified_dependency_in_group(self):
        data = self.commit["commit"]
        data["message"] = data["message"].replace("semver-minor", "unknown")
        self.check_recovery()

    def test_no_successful_ci_for_head(self):
        for conclusion in ("failure", "cancelled", None):
            self.ci[0]["conclusion"] = conclusion
            self.check_recovery()
        self.ci = [{"headSha": "old", "conclusion": "success"}]
        self.check_recovery()
