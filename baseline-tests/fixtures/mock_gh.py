"""Local GitHub CLI fixture. Every request is handled without networking."""

import json
import os
import sys
from pathlib import Path

REPO = "repos/octocat/example"
MERGE = {
    "allow_squash_merge": True, "allow_merge_commit": False,
    "allow_rebase_merge": False, "allow_auto_merge": False,
}
DEPENDABOT_ALERTS = f"{REPO}/vulnerability-alerts"
DEPENDABOT_UPDATES = f"{REPO}/automated-security-fixes"
CODEQL = f"{REPO}/code-scanning/default-setup"
ACTIONS = f"{REPO}/actions/permissions"
SHA = "a" * 40
SCANNING = ("secret_scanning", "secret_scanning_push_protection")


def actions_state(state, name, default):
    path = state / f"actions-{name}.json"
    return json.loads(path.read_text()) if path.exists() else default


def read_response(state, route):
    if route == REPO:
        response = {
            "id": 5,
            "full_name": "octocat/different" if (state / "wrong-repo").exists() else "octocat/example",
            "permissions": {"admin": True},
            "visibility": "private" if (state / "private").exists() else "public",
            "archived": False,
            "disabled": False,
            "default_branch": "main",
            "owner": {"login": "octocat", "id": 999, "type": "User"},
        }
        merge = state / "merge.json"
        response.update(json.loads(merge.read_text()) if merge.exists() else MERGE)
        if not (state / "unsupported").exists():
            response["security_and_analysis"] = {
                feature: {"status": "enabled" if (state / feature).exists() else "disabled"}
                for feature in SCANNING
            }
        return response
    if route == "user":
        requests = (state / "requests").read_text().splitlines()
        first_apply = (state / "identity-changes-before-first-write").exists() and any(
            request.startswith(f"GET {REPO}/rulesets?") for request in requests
        )
        writes = [i for i, request in enumerate(requests) if not request.startswith("GET ")]
        second_apply = (
            (state / "identity-changes-before-second-write").exists()
            and len(writes) == 1 and requests[writes[0] + 1:].count("GET user") >= 2
        )
        wrong = (state / "wrong-identity").exists() or first_apply or second_apply
        login = "blacklabssecurity-dev" if wrong else "octocat"
        return {"login": login, "id": 999}
    if route == "users/octocat":
        return {"login": "octocat", "id": 999, "type": "User"}
    if route == f"{REPO}/branches/main":
        return {"commit": {"sha": SHA}}
    if route == f"{REPO}/commits/{SHA}/check-runs":
        if (state / "no-check").exists():
            return {"check_runs": []}
        if (state / "checks-forbidden").exists():
            sys.exit("gh: Resource not accessible (HTTP 403)")
        return {"check_runs": [{
            "name": "Validate Secure Development Baseline",
            "app": {"id": 15368},
            "status": "completed",
            "conclusion": "success",
        }]}
    if route == ACTIONS:
        if (state / "sha-unreadable").exists():
            return {"enabled": True, "allowed_actions": "selected"}
        return actions_state(state, "policy", {
            "enabled": True, "allowed_actions": "all", "sha_pinning_required": False,
        })
    if route == f"{ACTIONS}/selected-actions":
        assert read_response(state, ACTIONS)["allowed_actions"] == "selected"
        selected = actions_state(state, "selected", {
            "github_owned_allowed": False,
            "verified_allowed": True,
            "patterns_allowed": ["external/*"],
        })
        if (state / "private").exists():
            selected.pop("patterns_allowed", None)
        return selected
    if route == f"{ACTIONS}/artifact-and-log-retention":
        if (state / "retention-unreadable").exists():
            sys.exit("mock retention API unavailable")
        return actions_state(state, "retention", {"days": 180, "maximum_allowed_days": 365})
    if route == f"{ACTIONS}/fork-pr-contributor-approval":
        return actions_state(state, "approval", {"approval_policy": "first_time_contributors"})
    if route == f"{REPO}/actions/permissions/workflow":
        hardened = (state / "actions").exists()
        return {
            "default_workflow_permissions": "read" if hardened else "write",
            "can_approve_pull_request_reviews": not hardened,
        }
    if route == f"{REPO}/private-vulnerability-reporting":
        if (state / "read-failure").exists():
            sys.exit("mock API failure with synthetic-secret")
        return {"enabled": (state / "reporting").exists()}
    if route == DEPENDABOT_ALERTS:
        if (state / "unsupported").exists() or (state / "alerts-disabled").exists():
            print("HTTP/2.0 404 Not Found")
            sys.exit(1)
        print("HTTP/2.0 204 No Content\n")
        sys.exit(0)
    if route == DEPENDABOT_UPDATES:
        if (state / "unsupported").exists() or (state / "updates-unreadable").exists():
            sys.exit(1)
        return {
            "enabled": not (state / "updates-disabled").exists(),
            "paused": (state / "updates-paused").exists(),
        }
    if route == CODEQL:
        if (state / "unsupported").exists():
            sys.exit(1)
        configuring = state / "codeql-configuring"
        if configuring.exists():
            configuring.unlink()
            return {"state": "not-configured"}
        return {
            "state": "not-configured" if (state / "codeql-unconfigured").exists() else "configured",
            "languages": ["actions", "python"],
            "query_suite": "extended",
        }
    if route == f"{REPO}/code-scanning/analyses":
        return [{"tool": {"name": "CodeQL"}}] if (state / "advanced-codeql").exists() else []
    if route == f"{REPO}/rulesets":
        # Put the managed rulesets on the second page.
        print("[]")
        return [
            {
                "name": json.loads(path.read_text())["name"],
                "id": int(path.stem),
                "source_type": "Repository",
                "source": "octocat/example",
            }
            for path in sorted(state.glob("[0-9].json"))
        ]
    if route.startswith(f"{REPO}/rulesets/"):
        result = json.loads((state / f"{route.rsplit('/', 1)[-1]}.json").read_text())
        if (state / "hidden-bypass").exists():
            del result["bypass_actors"]
        return result
    sys.exit(f"Unexpected mock read: {route}")


def write_response(state, method, route, payload):
    if (state / "write-failure").exists():
        sys.exit("mock write rejected")
    if (state / "discard-write").exists():
        return
    if (method, route) == ("PUT", f"{REPO}/actions/permissions/workflow"):
        assert payload == {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        }
        (state / "actions").touch()
    elif (method, route) == ("PUT", ACTIONS):
        assert payload["enabled"] and payload["sha_pinning_required"]
        assert payload["allowed_actions"] in ("selected", "local_only")
        (state / "actions-policy.json").write_text(json.dumps(payload))
    elif (method, route) == ("PUT", f"{ACTIONS}/selected-actions"):
        assert read_response(state, ACTIONS)["allowed_actions"] == "selected"
        assert payload["verified_allowed"] is False
        if (state / "private").exists():
            assert "patterns_allowed" not in payload
        else:
            assert all(pattern.lstrip().startswith("!") for pattern in payload["patterns_allowed"])
        if (state / "discard-selected").exists():
            return
        (state / "actions-selected.json").write_text(json.dumps(payload))
    elif (method, route) == ("PUT", f"{ACTIONS}/artifact-and-log-retention"):
        assert payload == {"days": 90}
        (state / "actions-retention.json").write_text(json.dumps(payload))
    elif (method, route) == ("PUT", f"{ACTIONS}/fork-pr-contributor-approval"):
        assert payload == {"approval_policy": "all_external_contributors"}
        (state / "actions-approval.json").write_text(json.dumps(payload))
    elif (method, route) == ("PUT", f"{REPO}/private-vulnerability-reporting"):
        assert payload is None
        (state / "reporting").touch()
    elif (method, route) == ("PUT", DEPENDABOT_ALERTS):
        assert payload is None
        if not (state / "discard-alerts").exists():
            (state / "alerts-disabled").unlink()
    elif (method, route) == ("PUT", DEPENDABOT_UPDATES):
        assert payload is None and not (state / "alerts-disabled").exists()
        (state / "updates-disabled").unlink(missing_ok=True)
        (state / "updates-paused").unlink(missing_ok=True)
    elif (method, route) == ("PATCH", CODEQL):
        assert payload == {"state": "configured"}
        if (state / "async-codeql").exists():
            (state / "codeql-configuring").touch()
        (state / "codeql-unconfigured").unlink()
    elif (method, route) == ("PATCH", REPO) and "security_and_analysis" not in payload:
        assert payload == MERGE
        (state / "merge.json").write_text(json.dumps(payload))
    elif (method, route) == ("PATCH", REPO):
        features = payload["security_and_analysis"]
        assert len(features) == 1
        for feature, value in features.items():
            assert feature in SCANNING and value == {"status": "enabled"}
            (state / feature).touch()
    elif (method, route) == ("POST", f"{REPO}/rulesets"):
        assert payload["enforcement"] == "active"
        if payload["name"] == "Protect-Main-Branch":
            assert payload["bypass_actors"] == []
            identifier = 1
        else:
            assert payload["name"] == "Owner-Only-Merge"
            assert (state / "1.json").exists()
            assert payload["bypass_actors"] == [
                {"actor_id": 999, "actor_type": "User", "bypass_mode": "always"}
            ]
            identifier = 2
        with (state / f"{identifier}.json").open("x") as ruleset:
            json.dump(payload, ruleset)
    else:
        sys.exit(f"Unexpected mock write: {method} {route}")


def main():
    args = sys.argv[1:]
    assert args[0] == "api" and args[args.index("--hostname") + 1] == "github.com"
    assert os.environ.get("GH_DEBUG") == ""
    index = args.index("--method")
    method, endpoint = args[index + 1:index + 3]
    route = endpoint.partition("?")[0]
    state = Path(os.environ["MOCK_GH_STATE"])
    with (state / "requests").open("a") as log:
        log.write(f"{method} {endpoint}\n")
    if method == "GET":
        if route.endswith(("/rulesets", "/check-runs")):
            assert "--paginate" in args
        if route.endswith("/rulesets"):
            assert "includes_parents=true" in endpoint
        if route == DEPENDABOT_ALERTS:
            assert "--include" in args
        if route.endswith("/code-scanning/analyses"):
            assert "tool_name=CodeQL" in endpoint
        print(json.dumps(read_response(state, route)))
    else:
        payload = json.load(sys.stdin) if "--input" in args else None
        write_response(state, method, route, payload)


if __name__ == "__main__":
    sys.stdout.reconfigure(newline="\n")
    main()
