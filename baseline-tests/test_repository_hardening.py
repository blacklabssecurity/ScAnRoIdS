"""Run with python3 -m unittest discover -s baseline-tests -v. Uses a local gh fixture."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from mock_process import run_bash

ROOT = Path(__file__).resolve().parents[1]
REPO = "octocat/example"
API_REPO = f"repos/{REPO}"
TOKEN_NAMES = ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")
TIMEOUT_ENV = "HARDENING_MOCK_TIMEOUT_SECONDS"
# Keep Git Bash from rewriting API arguments passed to native Python.
MOCK_LAUNCHER = """#!/bin/bash
gh() {
    if [[ ! -x $MOCK_GH_PYTHON ]]; then
        printf '%s\n' 'Mock gh Python interpreter is missing or not executable.' >&2
        return 127
    fi
    MSYS2_ARG_CONV_EXCL='*' "$MOCK_GH_PYTHON" -I -S "$MOCK_GH_SCRIPT" "$@"
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    gh "$@"
fi
"""
# Let Bash prepend a POSIX directory to its own PATH on every invocation.
WITH_MOCK_GH = """
set -e
mock="$(pwd -P)/bin/gh"
export PATH="${mock%/*}:$PATH"
hash -r
resolved=$(command -v gh || :)
if [[ $(type -t gh) != file || $resolved != "$mock" ]]; then
    printf 'Refusing to run: expected mock gh at %s, resolved %s\n' "$mock" "${resolved:-<missing>}" >&2
    exit 125
fi
# Keep exercising the executable in the probe. The scripts use the same launcher
# as a Bash function, eliminating a shell process per API request.
if [[ $1 != gh ]]; then
    source "$mock"
    export -f gh
fi
exec "$@"
"""
MERGE = {
    "allow_squash_merge": True, "allow_merge_commit": False,
    "allow_rebase_merge": False, "allow_auto_merge": False,
}
APPLICATION_CHECKS = [
    {"context": "Linux application tests", "integration_id": 15368},
    {"context": "lint", "integration_id": 15368},
]
DEPENDABOT_ALERTS = f"{API_REPO}/vulnerability-alerts"
DEPENDABOT_UPDATES = f"{API_REPO}/automated-security-fixes"
CODEQL = f"{API_REPO}/code-scanning/default-setup"
ACTIONS = f"{API_REPO}/actions/permissions"
EXPECTED_WRITES = [
    f"PUT {ACTIONS}/workflow",
    f"PUT {ACTIONS}",
    f"PUT {ACTIONS}/selected-actions",
    f"PUT {ACTIONS}/artifact-and-log-retention",
    f"PUT {ACTIONS}/fork-pr-contributor-approval",
    f"PUT {API_REPO}/private-vulnerability-reporting",
    f"PATCH {API_REPO}",
    f"PATCH {API_REPO}",
    f"POST {API_REPO}/rulesets",
    f"POST {API_REPO}/rulesets",
]


def command_timeout(env):
    default = "180" if sys.platform == "win32" else "30"
    value = env.get(TIMEOUT_ENV, default)
    try:
        seconds = int(value)
        if 1 <= seconds <= 600:
            return seconds
    except ValueError:
        pass
    raise ValueError(f"{TIMEOUT_ENV} must be a whole number of seconds from 1 to 600")


class RepositoryHardeningTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="mock gh ")
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        bin_path = self.state / "bin"
        bin_path.mkdir()
        self.mock = bin_path / "gh"
        self.mock.write_bytes(MOCK_LAUNCHER.encode("ascii"))
        self.mock.chmod(0o700)
        config_path = self.state / "gh-config"
        config_path.mkdir()
        self.bash = shutil.which("bash")
        self.assertIsNotNone(self.bash, "Bash is required (use Git Bash on Windows)")
        self.timeout = command_timeout(os.environ)
        self.env = self.mock_env(os.environ)
        probe = self.probe_mock(self.env)
        self.assertEqual(probe.returncode, 0, f"Mock gh probe failed:\n{probe.stdout}{probe.stderr}")
        log = self.state / "requests"
        self.assertTrue(log.is_file(), "Mock gh probe did not create the requests log")
        self.assertEqual(log.read_text().splitlines(), [f"GET {API_REPO}"])
        self.assertEqual(json.loads(probe.stdout)["full_name"], REPO)
        log.unlink()

    def mock_env(self, parent):
        return {
            **{
                name: value for name, value in parent.items()
                if name not in {"BASH_ENV", "ENV", "GITHUB_TOKEN", "GITHUB_ENTERPRISE_TOKEN"}
                and not name.startswith(("GH_", "BASH_FUNC_"))
            },
            "MOCK_GH_STATE": self.state.as_posix(),
            "MOCK_GH_PYTHON": Path(sys.executable).as_posix(),
            "MOCK_GH_SCRIPT": (ROOT / "baseline-tests/fixtures/mock_gh.py").as_posix(),
            "GH_CONFIG_DIR": (self.state / "gh-config").as_posix(),
            "GH_DEBUG": "api",
            "GH_PROMPT_DISABLED": "1",
        }

    def probe_mock(self, env):
        return self.run_with_mock(
            "gh", "api", "--hostname", "github.com", "--method", "GET", API_REPO,
            env={**env, "GH_DEBUG": ""},
        )

    def run_with_mock(self, *command, env):
        return self.run_bash(WITH_MOCK_GH, *command, env=env)

    def run_bash(self, script, *args, env):
        return run_bash(self.bash, script, args, cwd=self.state, env=env, timeout=self.timeout)

    def call_script(self, script, *flags, expected=0):
        profile = os.environ.get("HARDENING_MOCK_PROFILE") == "1"
        log = self.state / "requests"
        previous_requests = len(log.read_bytes().splitlines()) if profile and log.exists() else 0
        started = time.monotonic()
        try:
            run = self.run_with_mock(
                Path(self.bash).as_posix(), "--noprofile", "--norc",
                (ROOT / f"scripts/{script}-repository.sh").as_posix(),
                "--repo", REPO, *flags, env=self.env,
            )
        except subprocess.TimeoutExpired:
            self.fail(f"{script}-repository.sh exceeded the {self.timeout}s mock command timeout. "
                      f"Adjust {TIMEOUT_ENV} for slower runners.")
        finally:
            if profile:
                requests = len(log.read_bytes().splitlines()) if log.exists() else 0
                print(f"{self._testMethodName}: {script} {' '.join(flags)} "
                      f"in {time.monotonic() - started:.2f}s, {requests - previous_requests} mock requests",
                      file=sys.stderr, flush=True)
        output = run.stdout + run.stderr
        self.assertEqual(run.returncode, expected, output)
        return output

    def test_missing_mock_refuses_to_run_with_fallback_gh(self):
        self.mock.unlink()
        fallback = self.state / "fallback"
        fallback.mkdir()
        decoy = fallback / "gh"
        decoy.write_bytes(b"#!/bin/sh\n: > fallback-invoked\n")
        decoy.chmod(0o700)
        env = {**self.env, "PATH": os.pathsep.join((str(fallback), self.env["PATH"]))}
        run = self.run_with_mock("gh", env=env)
        self.assertEqual(run.returncode, 125, run.stdout + run.stderr)
        self.assertIn("/fallback/gh", run.stderr.replace("\\", "/"))
        self.assertFalse((self.state / "fallback-invoked").exists())

    def test_fixture_resolution_precedes_installed_gh(self):
        run = self.run_bash("command -v gh", env=self.env)
        if run.returncode == 1:
            self.skipTest("No installed gh on Bash PATH")
        self.assertEqual(run.returncode, 0, run.stderr)
        installed_gh = run.stdout.strip()
        probe = self.probe_mock(self.env)
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertEqual((self.state / "requests").read_text().splitlines(), [f"GET {API_REPO}"])

        self.mock.unlink()
        # Use a harmless command even if the guard regresses. Never start the installed CLI.
        refused = self.run_with_mock(Path(self.bash).as_posix(), "-c", "exit 0", env=self.env)
        self.assertEqual(refused.returncode, 125, refused.stdout + refused.stderr)
        self.assertIn(f"resolved {installed_gh}", refused.stderr)

    def test_missing_interpreter_stops_before_request(self):
        env = {**self.env, "MOCK_GH_PYTHON": (self.state / "missing python.exe").as_posix()}
        probe = self.probe_mock(env)
        self.assertEqual(probe.returncode, 127, probe.stdout + probe.stderr)
        self.assertIn("Mock gh Python interpreter is missing or not executable.", probe.stderr)
        self.assertFalse((self.state / "requests").exists())

    def test_deployment_bash_imports_mock_launcher(self):
        run = self.run_with_mock(
            Path(self.bash).as_posix(), "--noprofile", "--norc", "-c",
            '[[ $(type -t gh) == function ]] && GH_DEBUG= gh api --hostname github.com --method GET "$1"',
            "mock-gh", API_REPO, env=self.env,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual((self.state / "requests").read_text().splitlines(), [f"GET {API_REPO}"])

    def test_mock_command_timeout_is_bounded(self):
        self.assertEqual(command_timeout({TIMEOUT_ENV: "1"}), 1)
        self.assertEqual(command_timeout({TIMEOUT_ENV: "600"}), 600)
        for value in ("", "0", "-1", "601", "inf", "1.5"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, TIMEOUT_ENV):
                command_timeout({TIMEOUT_ENV: value})

    def test_mock_timeout_terminates_descendants(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            run_bash(
                self.bash,
                '( : > child-ready; sleep 8; : > child-survived ) & wait',
                (), cwd=self.state, env=self.env, timeout=5,
            )
        self.assertTrue((self.state / "child-ready").exists())
        time.sleep(4)
        self.assertFalse((self.state / "child-survived").exists())

    def test_child_uses_empty_config_and_drops_inherited_credentials(self):
        inherited_config = self.state / "inherited config"
        inherited_config.mkdir()
        inherited_hosts = inherited_config / "hosts.yml"
        inherited_hosts.write_text("synthetic host config\n")
        env = self.mock_env({
            **os.environ,
            **dict.fromkeys(TOKEN_NAMES, "synthetic token"),
            "GH_CONFIG_DIR": inherited_config.as_posix(),
            "GH_HOST": "example.invalid",
        })
        run = self.run_with_mock(
            Path(sys.executable).as_posix(), "-c",
            "import json, os, sys; from pathlib import Path; "
            "config = Path(os.environ['GH_CONFIG_DIR']); "
            "print(json.dumps([str(config), list(config.iterdir()), "
            "[name for name in sys.argv[1:] if name in os.environ]]))",
            *TOKEN_NAMES, "GH_HOST", env=env,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        path, entries, inherited = json.loads(run.stdout)
        self.assertEqual(Path(path), self.state / "gh-config")
        self.assertEqual(entries, [])
        self.assertEqual(inherited, [])
        self.assertEqual(inherited_hosts.read_text(), "synthetic host config\n")

    def writes(self):
        log = self.state / "requests"
        if not log.exists():
            return []
        return [line for line in log.read_text().splitlines() if not line.startswith("GET ")]

    def test_dry_run_defaults_to_read_only(self):
        output = self.call_script("initialize")
        self.assertIn("Dry run complete", output)
        self.assertIn("Create active Owner-Only-Merge ruleset", output)
        self.assertEqual(self.writes(), [])

    def test_apply_is_idempotent_and_verifier_is_read_only(self):
        output = self.call_script("initialize", "--apply")
        self.assertEqual(output.count("Confirmed read-back for"), len(EXPECTED_WRITES))
        self.assertEqual(self.writes(), EXPECTED_WRITES)
        self.assertEqual(json.loads((self.state / "actions-selected.json").read_text()), {
            "github_owned_allowed": True, "verified_allowed": False, "patterns_allowed": [],
        })
        self.call_script("verify", "--confirm-manual-review")
        self.call_script("verify", "--apply", expected=1)
        self.call_script("initialize", "--apply")
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_extra_source_bound_checks_are_preserved(self):
        self.call_script("initialize", "--apply")
        primary = self.state / "1.json"
        ruleset = json.loads(primary.read_text())
        status_checks = next(rule["parameters"] for rule in ruleset["rules"]
                             if rule["type"] == "required_status_checks")
        status_checks["required_status_checks"][:0] = APPLICATION_CHECKS
        stronger_policy = json.dumps(ruleset)
        primary.write_text(stronger_policy)

        self.call_script("verify", "--confirm-manual-review")
        for _ in range(2):
            output = self.call_script("initialize", "--apply")
            self.assertIn("Verified Protect-Main-Branch.", output)
            self.assertEqual(primary.read_text(), stronger_policy)
            self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_extra_checks_do_not_mask_policy_drift(self):
        self.call_script("initialize", "--apply")
        primary = self.state / "1.json"
        original_policy = primary.read_text()
        for drift in ("missing baseline", "wrong baseline source", "unbound extra check",
                      "strict disabled", "creation enforcement disabled", "missing deletion rule"):
            with self.subTest(drift=drift):
                ruleset = json.loads(original_policy)
                params = next(rule["parameters"] for rule in ruleset["rules"]
                              if rule["type"] == "required_status_checks")
                baseline = params["required_status_checks"][0]
                params["required_status_checks"] = [*APPLICATION_CHECKS, baseline]
                if drift == "missing baseline":
                    params["required_status_checks"].remove(baseline)
                elif drift == "wrong baseline source":
                    baseline["integration_id"] += 1
                elif drift == "unbound extra check":
                    params["required_status_checks"][0] = {"context": "Linux application tests"}
                elif drift == "strict disabled":
                    params["strict_required_status_checks_policy"] = False
                elif drift == "creation enforcement disabled":
                    params["do_not_enforce_on_create"] = True
                elif drift == "missing deletion rule":
                    ruleset["rules"] = [rule for rule in ruleset["rules"] if rule["type"] != "deletion"]
                primary.write_text(json.dumps(ruleset))

                for script, argument in (("verify", "--confirm-manual-review"),
                                         ("initialize", "--apply")):
                    output = self.call_script(script, argument, expected=1)
                    self.assertIn("Protect-Main-Branch differs from the approved policy", output)
                self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_wrong_identity_fails_before_writes(self):
        (self.state / "wrong-identity").touch()
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn("authorized individual owner", output)
        self.assertEqual(self.writes(), [])

    def test_wrong_repository_response_fails_before_writes(self):
        (self.state / "wrong-repo").touch()
        self.call_script("initialize", "--apply", expected=1)
        self.assertEqual((self.state / "requests").read_text().splitlines(), [f"GET {API_REPO}"])
        self.assertEqual(self.writes(), [])

    def test_read_failure_blocks_apply_and_hides_api_diagnostics(self):
        (self.state / "read-failure").touch()
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn(f"GET {API_REPO}/private-vulnerability-reporting failed", output)
        self.assertNotIn("synthetic-secret", output)
        self.assertEqual(self.writes(), [])

    def test_write_failure_stops_apply(self):
        (self.state / "write-failure").touch()
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn(f"{EXPECTED_WRITES[0]} failed", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES[:1])

    def test_unconfirmed_write_stops_apply(self):
        (self.state / "discard-write").touch()
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn("Read-back did not confirm", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES[:1])

    def test_unsupported_optional_settings_are_reported_and_skipped(self):
        (self.state / "unsupported").touch()
        output = self.call_script("initialize", "--apply")
        for feature in (
            "secret_scanning", "secret_scanning_push_protection",
            "Dependabot vulnerability alerts", "Dependabot security updates", "CodeQL default setup",
        ):
            self.assertIn(f"Unverified or unsupported: {feature}.", output)
        self.assertEqual(self.writes(), [write for write in EXPECTED_WRITES if not write.startswith("PATCH ")])

    def set_actions(self, setting, value):
        (self.state / f"actions-{setting}.json").write_text(json.dumps(value))

    def test_local_only_and_shorter_retention_are_preserved(self):
        self.set_actions("policy", {"enabled": True, "allowed_actions": "local_only", "sha_pinning_required": False})
        self.set_actions("retention", {"days": 30})
        self.call_script("initialize", "--apply")
        self.assertEqual(json.loads((self.state / "actions-policy.json").read_text()), {
            "enabled": True, "allowed_actions": "local_only", "sha_pinning_required": True,
        })
        for path in ("selected-actions", "artifact-and-log-retention"):
            self.assertNotIn(f"PUT {ACTIONS}/{path}", self.writes())
        self.call_script("verify", "--confirm-manual-review")

    def test_selected_policy_preserves_github_owned_block_and_deny_patterns(self):
        self.set_actions("policy", {"enabled": True, "allowed_actions": "selected", "sha_pinning_required": False})
        self.set_actions("selected", {
            "github_owned_allowed": False, "verified_allowed": True,
            "patterns_allowed": ["external/*", "!actions/example@*"],
        })
        self.call_script("initialize", "--apply")
        self.assertEqual(json.loads((self.state / "actions-selected.json").read_text()), {
            "github_owned_allowed": False, "verified_allowed": False,
            "patterns_allowed": ["!actions/example@*"],
        })
        self.call_script("verify", "--confirm-manual-review")

    def test_nonpublic_repository_skips_unsupported_patterns(self):
        (self.state / "private").touch()
        output = self.call_script("initialize", "--apply")
        self.assertIn("allowlist patterns are unsupported for nonpublic repositories", output)
        self.assertNotIn("patterns_allowed", json.loads((self.state / "actions-selected.json").read_text()))

    def test_unreadable_actions_setting_blocks_all_writes(self):
        (self.state / "retention-unreadable").touch()
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn(f"GET {ACTIONS}/artifact-and-log-retention failed", output)
        self.assertEqual(self.writes(), [])

    def test_unconfirmed_selected_settings_stop_apply(self):
        (self.state / "discard-selected").touch()
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn("Selected Actions read-back did not preserve", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES[:3])

    def test_verifier_rejects_actions_drift(self):
        self.call_script("initialize", "--apply")
        self.set_actions("approval", {"approval_policy": "first_time_contributors"})
        output = self.call_script("verify", expected=1)
        self.assertIn("Require maintainer approval for all external contributors", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_dependabot_alerts_then_updates_and_squash_only_merge(self):
        for flag in ("alerts-disabled", "updates-disabled"):
            (self.state / flag).touch()
        merge = self.state / "merge.json"
        merge.write_text(json.dumps({key: not value for key, value in MERGE.items()}))
        output = self.call_script("initialize", "--apply")
        self.assertIn("Confirmed read-back for dependabot_alerts", output)
        self.assertIn("Confirmed read-back for dependabot_updates", output)
        self.assertIn("Confirmed read-back for merge", output)
        self.assertEqual(json.loads(merge.read_text()), MERGE)
        expected = [*EXPECTED_WRITES[:-2], f"PUT {DEPENDABOT_ALERTS}", f"PUT {DEPENDABOT_UPDATES}",
                    f"PATCH {API_REPO}", *EXPECTED_WRITES[-2:]]
        self.call_script("verify", "--confirm-manual-review")
        self.call_script("initialize", "--apply")
        self.assertEqual(self.writes(), expected)

    def test_dependabot_paused_updates_are_reported_for_manual_review(self):
        (self.state / "updates-paused").touch()
        output = self.call_script("initialize", "--apply")
        self.assertIn("Dependabot security updates are enabled but paused", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)
        self.assertIn("Dependabot security updates are enabled but paused",
                      self.call_script("verify", "--confirm-manual-review", expected=2))

    def test_ambiguous_dependabot_404_is_manual(self):
        (self.state / "alerts-disabled").touch()
        (self.state / "updates-unreadable").touch()
        output = self.call_script("initialize", "--apply")
        self.assertIn("Unverified or unsupported: Dependabot vulnerability alerts", output)
        self.assertIn("Unverified or unsupported: Dependabot security updates", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_dependabot_alerts_failed_readback_blocks_updates(self):
        for flag in ("alerts-disabled", "updates-disabled", "discard-alerts"):
            (self.state / flag).touch()
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn("Dependabot alerts read-back did not confirm", output)
        self.assertEqual(self.writes(), [*EXPECTED_WRITES[:-2], f"PUT {DEPENDABOT_ALERTS}"])

    def test_codeql_default_setup_requires_confirmation_and_verifies_async(self):
        for flag in ("codeql-unconfigured", "async-codeql"):
            (self.state / flag).touch()
        output = self.call_script("initialize", "--apply")
        self.assertIn("Confirm no advanced workflows", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)
        output = self.call_script("verify", expected=1)
        self.assertIn("Enable CodeQL default setup", output)
        output = self.call_script("initialize", "--apply", "--confirm-no-advanced-codeql")
        self.assertIn("Confirmed read-back for codeql", output)
        self.call_script("verify", "--confirm-manual-review")
        self.assertEqual(self.writes(), [*EXPECTED_WRITES, f"PATCH {CODEQL}"])

    def test_existing_codeql_analysis_blocks_default_setup(self):
        for flag in ("codeql-unconfigured", "advanced-codeql"):
            (self.state / flag).touch()
        output = self.call_script("initialize", "--apply", "--confirm-no-advanced-codeql")
        self.assertIn("Preserve advanced CodeQL setup", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_merge_disabled_all_methods_is_preserved(self):
        (self.state / "merge.json").write_text(json.dumps(dict.fromkeys(MERGE, False)))
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn("All merge methods are disabled", output)
        self.assertEqual(self.writes(), [])

    def test_verifier_detects_merge_settings_drift(self):
        self.call_script("initialize", "--apply")
        (self.state / "merge.json").write_text(json.dumps({**MERGE, "allow_auto_merge": True}))
        output = self.call_script("verify", expected=1)
        self.assertIn("Allow squash only and disable auto-merge", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_verification_fails_on_ruleset_mismatch_and_apply_preserves_it(self):
        self.call_script("initialize", "--apply")
        primary = self.state / "1.json"
        ruleset = json.loads(primary.read_text())
        ruleset["rules"].append({"type": "required_signatures"})
        primary.write_text(json.dumps(ruleset))
        for script, flags in (("verify", ()), ("initialize", ("--apply",))):
            output = self.call_script(script, *flags, expected=1)
            self.assertIn("Protect-Main-Branch differs from the approved policy", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)
        self.assertEqual(json.loads(primary.read_text()), ruleset)

    def test_full_verification_requires_owner_manual_review(self):
        self.call_script("initialize", "--apply")
        output = self.call_script("verify", expected=2)
        self.assertIn("Manual verification required", output)
        output = self.call_script("verify", "--confirm-manual-review")
        self.assertIn("Verified repository security policy.", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_unreadable_security_controls_remain_incomplete_after_confirmation(self):
        self.call_script("initialize", "--apply")
        (self.state / "unsupported").touch()
        output = self.call_script("verify", "--confirm-manual-review", expected=2)
        self.assertIn("Unverified or unsupported: secret_scanning", output)
        self.assertIn("Unverified or unsupported: CodeQL default setup", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_unreadable_sha_pinning_is_incomplete(self):
        self.call_script("initialize", "--apply")
        (self.state / "sha-unreadable").touch()
        output = self.call_script("verify", "--confirm-manual-review", expected=2)
        self.assertIn("full SHA pinning is unreadable", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_missing_required_check_is_failure(self):
        (self.state / "no-check").touch()
        output = self.call_script("verify", "--confirm-manual-review", expected=1)
        self.assertIn("Required baseline check did not succeed", output)
        self.assertEqual(self.writes(), [])

    def test_forbidden_check_endpoint_is_incomplete(self):
        (self.state / "checks-forbidden").touch()
        output = self.call_script("verify", "--confirm-manual-review", expected=2)
        self.assertIn("is unavailable (HTTP 403)", output)
        self.assertEqual(self.writes(), [])

    def test_extra_bypass_actor_is_failure_even_with_missing_manual_review(self):
        self.call_script("initialize", "--apply")
        owner_ruleset = self.state / "2.json"
        rules = json.loads(owner_ruleset.read_text())
        rules["bypass_actors"].append({"actor_id": 1000, "actor_type": "User", "bypass_mode": "always"})
        owner_ruleset.write_text(json.dumps(rules))
        output = self.call_script("verify", expected=1)
        self.assertIn("unexpected bypass actors or bypass modes", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_missing_required_status_rule_is_failure(self):
        self.call_script("initialize", "--apply")
        primary = self.state / "1.json"
        ruleset = json.loads(primary.read_text())
        ruleset["rules"] = [rule for rule in ruleset["rules"] if rule["type"] != "required_status_checks"]
        primary.write_text(json.dumps(ruleset))
        output = self.call_script("verify", expected=1)
        self.assertIn("Protect-Main-Branch differs from the approved policy", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)

    def test_identity_changes_after_plan_prevent_first_write(self):
        (self.state / "identity-changes-before-first-write").touch()
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn("authorized individual owner", output)
        self.assertEqual(self.writes(), [])

    def test_identity_changes_after_readback_prevent_next_write(self):
        (self.state / "identity-changes-before-second-write").touch()
        output = self.call_script("initialize", "--apply", expected=1)
        self.assertIn("Confirmed read-back for actions", output)
        self.assertIn("authorized individual owner", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES[:1])

    def test_unreadable_bypass_list_is_incomplete(self):
        self.call_script("initialize", "--apply")
        (self.state / "hidden-bypass").touch()
        output = self.call_script("verify", "--confirm-manual-review", expected=2)
        self.assertIn("bypass list is unreadable", output)
        self.assertEqual(self.writes(), EXPECTED_WRITES)


if __name__ == "__main__":
    unittest.main()
