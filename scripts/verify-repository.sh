#!/usr/bin/env bash

security_error() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

security_incomplete() {
    incomplete=true
    printf 'Incomplete: %s\n' "$*" >&2
}

security_unreadable() {
    if [[ $mode == verify ]]; then
        printf 'Incomplete: %s\n' "$*" >&2
        exit 2
    fi
    security_error "$*"
}

security_usage() {
    printf 'Usage: %s --repo OWNER/REPO [--owner LOGIN]' "${0##*/}"
    if [[ $mode == initialize ]]; then
        printf ' [--dry-run | --apply] [--confirm-no-advanced-codeql]\n'
        printf 'Defaults to a read-only plan. Apply requires the authorized owner session.\n'
    else
        printf ' [--confirm-manual-review]\n'
        printf 'Read-only verification exits 0 for verified, 1 for failure or drift, and 2 for incomplete.\n'
    fi
    printf 'Requires gh and jq. Organization repositories require an explicitly authorized --owner.\n'
}

# REST references: docs.github.com/rest/repos/repos (security settings),
# /rest/actions/permissions, /rest/code-scanning/code-scanning,
# /rest/repos/rules, and /rest/checks/runs.
# Keep gh diagnostics (including debug HTTP traffic) out of script output.
security_cli() {
    GH_DEBUG= GH_PROMPT_DISABLED=1 gh api --hostname github.com \
        -H 'Accept: application/vnd.github+json' \
        -H 'X-GitHub-Api-Version: 2022-11-28' "$@"
}

security_api() {
    security_cli "$@" 2>/dev/null
}

security_read() {
    local endpoint=$1 response
    shift
    if response=$(security_cli --method GET "$endpoint" "$@" 2>&1); then
        printf '%s\n' "$response"
        return
    fi
    # Classify gh's HTTP diagnostic without printing the response or headers.
    if [[ $response =~ \(HTTP[[:space:]](403|404)\)[[:space:]]*$ ]]; then
        security_unreadable "GET $endpoint is unavailable (HTTP ${BASH_REMATCH[1]})."
    fi
    security_error "GET $endpoint failed or is unsupported. Check access and repository capabilities."
}

security_json() {
    jq -e "$@" >/dev/null || security_error 'Invalid or unexpected JSON in policy or GitHub response.'
}

security_verify_owner() {
    local actor authorized repo_owner repo_owner_type login
    repo_state=$(security_read "$endpoint")
    security_json --arg target "$target" '
        (.full_name | ascii_downcase) == ($target | ascii_downcase)
        and .permissions.admin == true and .archived == false and .disabled == false
        and (.default_branch | type == "string" and length > 0)
        and (.id | type == "number" and . > 0)
        and (.owner.id | type == "number" and . > 0)
        and (.owner.login | type == "string" and length > 0)
    ' <<<"$repo_state"
    repository_id=$(jq -r .id <<<"$repo_state")
    default_branch=$(jq -r .default_branch <<<"$repo_state")
    repo_owner=$(jq -r .owner.login <<<"$repo_state")
    repo_owner_type=$(jq -r .owner.type <<<"$repo_state")
    case $repo_owner_type in
        User)
            authorized=${requested_owner:-$repo_owner}
            [[ ${authorized,,} == "${repo_owner,,}" ]] ||
                security_error 'The specified owner differs from the verified repository owner.'
            ;;
        Organization)
            authorized=$requested_owner
            [[ -n $authorized ]] || security_error 'An explicitly authorized --owner is required for an organization repository.'
            ;;
        *) security_error 'Unrecognized repository owner type.' ;;
    esac
    actor=$(security_read 'user')
    login=$(jq -r .login <<<"$actor")
    [[ ${login,,} == "${authorized,,}" && ${login,,} != blacklabssecurity-dev ]] ||
        security_error 'Authenticate as the authorized individual owner using a separate owner session.'
    authorized=$(security_read "users/$authorized")
    security_json --argjson actor "$actor" '
        .type == "User" and .id == $actor.id and (.id | type == "number" and . > 0 and floor == .)
        and (.login | ascii_downcase) == ($actor.login | ascii_downcase)
    ' <<<"$authorized"
    owner_id=$(jq -r .id <<<"$authorized")
    if [[ $repo_owner_type == User ]]; then
        [[ $owner_id == "$(jq -r .owner.id <<<"$repo_state")" ]] ||
            security_error 'The authenticated user ID differs from the repository owner ID.'
    fi
}

security_load_policy() {
    local config="$root/config/repository-security.json" token
    security_json '
        .schema_version == 1
        and [.rulesets[].path] == ["rulesets/protect-main-branch.json", "rulesets/owner-only-merge.json"]
        and .documented_policy.actions.default_workflow_permissions == "read"
        and (.documented_policy.actions |
            .can_approve_pull_request_reviews == false
            and .pin_actions_to_full_commit_sha == true
            and .allowed_actions == "selected"
            and .selected_actions == {github_owned_allowed:true,verified_allowed:false,patterns_allowed:[]}
            and .artifact_and_log_retention_max_days == 90
            and .fork_pr_contributor_approval == "all_external_contributors")
        and .documented_policy.private_vulnerability_reporting == true
        and .documented_policy.merge ==
            {allow_squash_merge:true,allow_merge_commit:false,allow_rebase_merge:false,allow_auto_merge:false}
        and (.documented_policy.enable_where_supported | sort) ==
            ["codeql_default_setup", "dependabot_alerts", "dependabot_security_updates",
             "dependency_analysis", "secret_scanning", "secret_scanning_push_protection"]
        and (.verified_repository_files.baseline_workflow.required_check | type == "string" and length > 0)
        and (.deployment.owner_actor_resolution.token | type == "string" and length > 0)
    ' "$config"
    actions_policy=$(jq -c .documented_policy.actions "$config")
    merge_policy=$(jq -c .documented_policy.merge "$config")
    check_name=$(jq -r .verified_repository_files.baseline_workflow.required_check "$config")
    token=$(jq -r .deployment.owner_actor_resolution.token "$config")
    primary=$(jq -ce . "$root/rulesets/protect-main-branch.json")
    secondary=$(jq -ce . "$root/rulesets/owner-only-merge.json")
    security_json --arg check "$check_name" '
        .name == "Protect-Main-Branch" and .target == "branch" and .enforcement == "active"
        and .conditions == {ref_name:{include:["~DEFAULT_BRANCH"],exclude:[]}}
        and .bypass_actors == []
        and ([.rules[].type] | sort) == ["deletion","non_fast_forward","pull_request","required_status_checks"]
        and any(.rules[]; .type == "pull_request"
            and .parameters.required_review_thread_resolution == true
            and .parameters.allowed_merge_methods == ["squash"])
        and any(.rules[]; .type == "required_status_checks"
            and .parameters.strict_required_status_checks_policy == true
            and .parameters.do_not_enforce_on_create == false
            and (.parameters.required_status_checks |
                length == 1 and .[0].context == $check
                and (.[0].integration_id | type == "number" and . > 0 and floor == .)))
    ' <<<"$primary"
    check_app_id=$(jq -r '.rules[] | select(.type == "required_status_checks") |
        .parameters.required_status_checks[0].integration_id' <<<"$primary")
    security_json --arg token "$token" '
        .name == "Owner-Only-Merge" and .target == "branch" and .enforcement == "active"
        and .conditions == {ref_name:{include:["~DEFAULT_BRANCH"],exclude:[]}}
        and .rules == [{type:"update"}]
        and .bypass_actors == [{actor_id:$token,actor_type:"User",bypass_mode:"always"}]
    ' <<<"$secondary"
    secondary=$(jq -c --argjson id "$owner_id" '.bypass_actors[0].actor_id = $id' <<<"$secondary")
}

security_ruleset() {
    local desired=$1 key=$2 name id detail count
    name=$(jq -r .name <<<"$desired")
    count=$(jq --arg name "$name" '[.[] | select((.name | ascii_downcase) == ($name | ascii_downcase))] | length' <<<"$rulesets")
    case $count in
        0) security_plan "$key" "Create active $name ruleset"; return ;;
        1) ;;
        *) security_error "Multiple rulesets match $name. Review with the repository owner." ;;
    esac
    id=$(jq -er --arg name "$name" --arg target "$target" '
        .[] | select((.name | ascii_downcase) == ($name | ascii_downcase))
        | select(.source_type == "Repository" and (.source | ascii_downcase) == ($target | ascii_downcase))
        | .id | select(type == "number" and . > 0 and floor == .)
    ' <<<"$rulesets") || security_error "$name matches an inherited or unreadable ruleset."
    detail=$(security_read "$endpoint/rulesets/$id")
    local bypass_readable=false
    if jq -e '(.bypass_actors | type == "array")' <<<"$detail" >/dev/null; then
        bypass_readable=true
        jq -e --argjson desired "$desired" '.bypass_actors == $desired.bypass_actors' \
            <<<"$detail" >/dev/null ||
            security_error "$name has unexpected bypass actors or bypass modes."
    elif [[ $mode == verify ]]; then
        security_incomplete "$name bypass list is unreadable. Owner review required."
    else
        security_unreadable "$name bypass list is unreadable. Owner review required."
    fi
    jq -e '
        (.name | type == "string") and (.target | type == "string")
        and (.enforcement | type == "string") and (.rules | type == "array")
        and (.conditions.ref_name | (.include | type == "array") and (.exclude | type == "array"))
    ' <<<"$detail" >/dev/null ||
        security_unreadable "$name policy fields are unreadable."
    jq -e --argjson desired "$desired" --arg key "$key" '
        def normalize: {name,target,enforcement,conditions,rules}
            | .rules |= sort_by(.type)
            | .conditions.ref_name |= (.include |= sort | .exclude |= sort);

        # Compare the rest of the policy exactly after verifying the check list.
        def normalize_primary_checks($required):
            .rules |= map(
                if .type == "required_status_checks" then
                    .parameters.required_status_checks |= (
                        if type == "array"
                            and all(.[];
                                (.context | type == "string" and test("\\S"))
                                and (.integration_id | type == "number" and . > 0 and floor == .))
                            and ($required - . == [])
                        then $required
                        else error("Missing required check or invalid check source")
                        end
                    )
                else .
                end
            );

        if $key == "primary" then
            ($desired.rules[] | select(.type == "required_status_checks")
                | .parameters.required_status_checks) as $required
            | normalize_primary_checks($required)
        else .
        end |
        normalize == ($desired | normalize)
    ' <<<"$detail" >/dev/null 2>&1 ||
        security_error "$name differs from the approved policy. Owner review required."
    if [[ $bypass_readable != true ]]; then return; fi
    printf 'Verified %s.\n' "$name"
}

security_check_baseline() {
    local ref commit checks
    ref=$(jq -rn --arg branch "$default_branch" '$branch | @uri')
    commit=$(security_read "$endpoint/branches/$ref")
    commit=$(jq -er '.commit.sha | select(type == "string" and test("^[0-9a-f]{40}$"))' <<<"$commit") ||
        security_unreadable 'Unable to verify the default-branch commit.'
    checks=$(security_read "$endpoint/commits/$commit/check-runs?filter=latest&per_page=100" --paginate)
    jq -se 'length > 0 and all(.[]; .check_runs | type == "array")
        and all(.[].check_runs[]; (.name | type == "string"))' <<<"$checks" >/dev/null ||
        security_unreadable 'Required check information is unreadable.'
    if jq -se --arg check "$check_name" '
        any(.[].check_runs[]; .name == $check and (.app.id | type != "number"))
    ' <<<"$checks" >/dev/null; then
        security_unreadable 'Required check source is unreadable.'
    fi
    jq -se --arg check "$check_name" --argjson app "$check_app_id" '
        any(.[].check_runs[]; .name == $check and .app.id == $app
            and .status == "completed" and .conclusion == "success")
    ' <<<"$checks" >/dev/null ||
        security_error 'Required baseline check did not succeed on the default-branch tip with the approved GitHub App.'
    printf 'Verified successful source-bound baseline check on the default branch.\n'
}

security_plan() {
    pending+=("$1")
    printf 'Pending: %s.\n' "$2"
}

security_inspect_actions() {
    local current allowed selected retention approval desired github_owned approval_policy retention_limit
    current=$(security_read "$actions_endpoint")
    jq -e '.enabled | type == "boolean"' <<<"$current" >/dev/null ||
        security_unreadable 'GitHub Actions enabled state is unreadable.'
    jq -e '.enabled' <<<"$current" >/dev/null ||
        security_error 'GitHub Actions is disabled. The required baseline check cannot be guaranteed.'
    jq -e '
        (.allowed_actions == "all" or .allowed_actions == "local_only" or .allowed_actions == "selected")
        and (.sha_pinning_required | type == "boolean")
    ' <<<"$current" >/dev/null ||
        security_unreadable 'Allowed Actions policy or full SHA pinning is unreadable or unsupported.'
    allowed=$(jq -r .allowed_actions <<<"$current")
    desired=$(jq -r .allowed_actions <<<"$actions_policy")
    permissions_payload=$(jq -c --arg desired "$desired" '
        {enabled,allowed_actions,sha_pinning_required:true}
        | if .allowed_actions == "all" then .allowed_actions = $desired else . end
    ' <<<"$current")
    if [[ $previous == actions_policy && $applied_actions_mode == local_only && $allowed != local_only ]]; then
        security_error 'Read-back did not preserve the local-only Actions policy.'
    fi
    if [[ $allowed == all || $(jq -r .sha_pinning_required <<<"$current") == false ]]; then
        security_plan actions_policy 'Restrict Actions to the selected or existing local-only policy and require full commit SHA pinning'
    else
        printf 'Verified Actions policy (%s) and full commit SHA pinning.\n' "$allowed"
    fi

    selected_before_permissions=''
    if [[ $allowed == selected ]]; then
        selected=$(security_read "$actions_endpoint/selected-actions")
        jq -e '
            (.github_owned_allowed | type == "boolean")
            and (.verified_allowed | type == "boolean")
        ' <<<"$selected" >/dev/null || security_unreadable 'Selected Actions settings are unreadable.'
        if [[ $previous == actions_policy && -n $applied_selected_before_permissions ]]; then
            jq -e --argjson before "$applied_selected_before_permissions" '
                ($before.github_owned_allowed or (.github_owned_allowed | not))
                and ($before.verified_allowed or (.verified_allowed | not))
                and (([
                    $before.patterns_allowed[]? | select(test("^\\s*!"))
                ] - (.patterns_allowed // [])) == [])
            ' <<<"$selected" >/dev/null ||
                security_error 'Actions permissions read-back did not preserve existing selected restrictions.'
        fi
        selected_before_permissions=$selected
        github_owned=$(jq -r .github_owned_allowed <<<"$selected")
        if [[ $previous == actions_policy && $applied_actions_from_all == true ]]; then
            # This policy previously allowed all actions, including GitHub-owned actions.
            github_owned=$(jq -r .selected_actions.github_owned_allowed <<<"$actions_policy")
        fi
        selected_payload=$(jq -c --argjson github "$github_owned" '
            {github_owned_allowed:$github, verified_allowed:false}
        ' <<<"$actions_policy")
        if [[ $visibility == public ]]; then
            jq -e '.patterns_allowed | type == "array" and all(.[]; type == "string")' <<<"$selected" >/dev/null ||
                security_unreadable 'Selected Actions allowlist is unreadable.'
            selected_payload=$(jq -c --argjson live "$selected" '
                .patterns_allowed = [$live.patterns_allowed[] | select(test("^\\s*!"))]
            ' <<<"$selected_payload")
        fi
        if [[ $previous == selected_actions ]]; then
            jq -e --argjson sent "$applied_actions_payload" '
                (.github_owned_allowed == $sent.github_owned_allowed)
                and (($sent | has("patterns_allowed") | not) or
                    (($sent.patterns_allowed - .patterns_allowed) == []))
            ' <<<"$selected" >/dev/null || security_error 'Selected Actions read-back did not preserve the requested restrictions.'
        fi
        if ! jq -e --argjson want "$selected_payload" 'contains($want)
            and (($want | has("patterns_allowed") | not) or .patterns_allowed == $want.patterns_allowed)
        ' <<<"$selected" >/dev/null; then
            security_plan selected_actions 'Restrict selected Actions to the approved GitHub-owned policy and remove external allow entries'
        else
            printf 'Verified selected Actions settings, including any stricter restrictions.\n'
        fi
    elif [[ $allowed == all ]]; then
        printf 'Selected Actions settings will be inspected after switching to selected policy.\n'
    elif [[ $previous == selected_actions ]]; then
        security_error 'Selected Actions policy changed during read-back.'
    fi
    if [[ $visibility != public ]]; then
        security_incomplete 'External Actions allowlist patterns are unsupported for nonpublic repositories.'
    fi
    actions_from_all=false
    if [[ $allowed == all ]]; then actions_from_all=true; fi

    retention=$(security_read "$actions_endpoint/artifact-and-log-retention")
    jq -e '.days | type == "number" and . >= 1 and floor == .' <<<"$retention" >/dev/null ||
        security_unreadable 'Actions retention is unreadable.'
    retention_limit=$(jq -r .artifact_and_log_retention_max_days <<<"$actions_policy")
    if [[ $(jq -r .days <<<"$retention") -gt $retention_limit ]]; then
        security_plan actions_retention "Limit Actions artifact and log retention to $retention_limit days"
    else
        printf 'Verified Actions retention of at most %s days.\n' "$retention_limit"
    fi

    approval=$(security_read "$actions_endpoint/fork-pr-contributor-approval")
    jq -e '
        .approval_policy == "first_time_contributors_new_to_github"
        or .approval_policy == "first_time_contributors"
        or .approval_policy == "all_external_contributors"
    ' <<<"$approval" >/dev/null || security_unreadable 'Fork PR workflow approval policy is unreadable.'
    approval_policy=$(jq -r .fork_pr_contributor_approval <<<"$actions_policy")
    if [[ $(jq -r .approval_policy <<<"$approval") != "$approval_policy" ]]; then
        security_plan actions_approval 'Require maintainer approval for all external contributors’ fork PR workflows'
    else
        printf 'Verified approval for all external contributors’ fork PR workflows.\n'
    fi
}

security_inspect_dependabot() {
    local alerts alerts_status='' updates='' updates_readable=false
    # gh returns nonzero for 404 but --include retains the documented HTTP status.
    alerts=$(security_api --method GET "$endpoint/vulnerability-alerts" --include) || :
    if [[ $alerts =~ ^HTTP/[^[:space:]]+[[:space:]]+([0-9]{3})([[:space:]]|$) ]]; then
        alerts_status=${BASH_REMATCH[1]}
    fi
    if updates=$(security_api --method GET "$endpoint/automated-security-fixes"); then
        security_json '(.enabled | type == "boolean") and (.paused | type == "boolean")' <<<"$updates"
        updates_readable=true
    fi

    case $alerts_status in
        204) printf 'Verified Dependabot vulnerability alerts.\n' ;;
        404)
            if [[ $updates_readable == true ]]; then
                security_plan dependabot_alerts 'Enable Dependabot alerts and the dependency graph'
            else
                security_incomplete 'Unverified or unsupported: Dependabot vulnerability alerts. Owner review required.'
            fi
            ;;
        *) security_incomplete 'Unverified or unsupported: Dependabot vulnerability alerts. Owner review required.' ;;
    esac
    if [[ $previous == dependabot_alerts && $alerts_status != 204 ]]; then
        security_error 'Dependabot alerts read-back did not confirm enablement.'
    fi

    if [[ $updates_readable != true ]]; then
        security_incomplete 'Unverified or unsupported: Dependabot security updates. Owner review required.'
    elif jq -e '.enabled' <<<"$updates" >/dev/null; then
        if jq -e '.paused' <<<"$updates" >/dev/null; then
            security_incomplete 'Manual review required: Dependabot security updates are enabled but paused.'
        else
            printf 'Verified Dependabot security updates.\n'
        fi
        return
    elif [[ $alerts_status == 204 ]]; then
        security_plan dependabot_updates 'Enable Dependabot security updates'
    else
        security_incomplete 'Dependabot security updates require enabled alerts. Review any unreadable alerts setting.'
    fi
    if [[ $previous == dependabot_updates ]]; then
        security_error 'Dependabot security updates read-back did not confirm enablement.'
    fi
}

security_inspect_codeql() {
    local setup analyses
    if ! setup=$(security_api --method GET "$codeql_endpoint"); then
        if [[ $previous == codeql ]]; then security_error 'CodeQL read-back is unavailable.'; fi
        security_incomplete 'Unverified or unsupported: CodeQL default setup. Owner review required.'
        return
    fi
    jq -e '.state == "configured" or .state == "not-configured"' <<<"$setup" >/dev/null ||
        security_unreadable 'CodeQL default setup state is unreadable.'
    if jq -e '.state == "configured"' <<<"$setup" >/dev/null; then
        printf 'Verified CodeQL default setup. Review successful analyses and coverage separately.\n'
        return
    fi
    if [[ $previous == codeql ]]; then security_error 'CodeQL read-back did not confirm default setup.'; fi
    if ! analyses=$(security_api --method GET "$endpoint/code-scanning/analyses?tool_name=CodeQL&per_page=1"); then
        security_incomplete 'Unverified: CodeQL analysis history. Owner review required before enabling default setup.'
        return
    fi
    jq -e 'type == "array"' <<<"$analyses" >/dev/null ||
        security_unreadable 'CodeQL analysis history is unreadable.'
    if jq -e 'length > 0' <<<"$analyses" >/dev/null; then
        security_incomplete 'Manual review required: existing CodeQL analysis history. Preserve advanced CodeQL setup.'
    elif [[ $mode == verify || $confirm_no_advanced_codeql == true ]]; then
        security_plan codeql 'Enable CodeQL default setup'
    else
        security_incomplete 'Manual review required: CodeQL default setup. Confirm no advanced workflows, inherited setup or external uploads before using --confirm-no-advanced-codeql.'
    fi
}

security_inspect_merge() {
    jq -e --argjson desired "$merge_policy" '
        . as $live | all($desired | keys[]; $live[.] | type == "boolean")
    ' <<<"$repo_state" >/dev/null ||
        security_unreadable 'Repository merge settings are unreadable. Check Contents and Administration permissions.'
    jq -e '.allow_squash_merge or .allow_merge_commit or .allow_rebase_merge' <<<"$repo_state" >/dev/null ||
        security_unreadable 'All merge methods are disabled. Owner review required before enabling squash.'
    if jq -e --argjson desired "$merge_policy" 'contains($desired)' <<<"$repo_state" >/dev/null; then
        printf 'Verified squash-only repository merge settings and disabled auto-merge.\n'
    else
        security_plan merge 'Allow squash only and disable auto-merge'
    fi
}

security_inspect() {
    local actions reporting status feature
    pending=()
    actions=$(security_read "$endpoint/actions/permissions/workflow")
    jq -e '
        (.default_workflow_permissions == "read" or .default_workflow_permissions == "write")
        and (.can_approve_pull_request_reviews | type == "boolean")
    ' <<<"$actions" >/dev/null || security_unreadable 'Default workflow permissions or PR approval setting is unreadable.'
    if ! jq -e '.default_workflow_permissions == "read" and .can_approve_pull_request_reviews == false' <<<"$actions" >/dev/null; then
        security_plan actions 'Set read-only default workflow permissions and disallow Actions PR approvals'
    else
        printf 'Verified default workflow permissions and Actions PR approval policy.\n'
    fi

    security_inspect_actions

    reporting=$(security_read "$endpoint/private-vulnerability-reporting")
    jq -e '.enabled | type == "boolean"' <<<"$reporting" >/dev/null ||
        security_unreadable 'Private vulnerability reporting setting is unreadable.'
    if [[ $(jq -r .enabled <<<"$reporting") == false ]]; then
        security_plan reporting 'Enable private vulnerability reporting'
    else
        printf 'Verified private vulnerability reporting.\n'
    fi

    for feature in secret_scanning secret_scanning_push_protection; do
        status=$(jq -r --arg feature "$feature" '.security_and_analysis[$feature].status // "unreadable"' <<<"$repo_state")
        case $status in
            enabled) printf 'Verified %s.\n' "$feature" ;;
            disabled) security_plan "$feature" "Enable $feature" ;;
            *) security_incomplete "Unverified or unsupported: $feature. Owner review required." ;;
        esac
    done
    security_inspect_dependabot
    security_inspect_codeql
    security_inspect_merge
    if [[ $manual_review != true ]]; then
        security_incomplete 'Manual verification required: security product entitlement and inherited configuration, dependency coverage, secret scanning options, legacy protection, workflow compatibility, CODEOWNERS eligibility, and effective access and merge enforcement.'
    fi
    printf 'Source repository settings in the manifest are reference values.\n'

    rulesets=$(security_read "$endpoint/rulesets?includes_parents=true&per_page=100" --paginate)
    rulesets=$(jq -cse '
        select(length > 0 and all(.[]; type == "array" and all(.[]; (.name | type == "string"))))
        | add
    ' <<<"$rulesets") || security_error 'Invalid ruleset listing.'
    security_ruleset "$primary" primary
    security_ruleset "$secondary" secondary
}

security_apply() {
    local operation=$1 method path payload feature
    case $operation in
        actions)
            method=PUT path="$endpoint/actions/permissions/workflow"
            payload='{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}'
            ;;
        actions_policy)
            method=PUT path=$actions_endpoint payload=$permissions_payload
            applied_actions_mode=$(jq -r .allowed_actions <<<"$payload")
            applied_selected_before_permissions=$selected_before_permissions
            applied_actions_from_all=$actions_from_all
            ;;
        selected_actions)
            method=PUT path="$actions_endpoint/selected-actions" payload=$selected_payload
            applied_actions_payload=$payload
            ;;
        actions_retention)
            method=PUT path="$actions_endpoint/artifact-and-log-retention"
            payload=$(jq -c '{days:.artifact_and_log_retention_max_days}' <<<"$actions_policy")
            ;;
        actions_approval)
            method=PUT path="$actions_endpoint/fork-pr-contributor-approval"
            payload=$(jq -c '{approval_policy:.fork_pr_contributor_approval}' <<<"$actions_policy")
            ;;
        reporting) method=PUT path="$endpoint/private-vulnerability-reporting" payload='' ;;
        dependabot_alerts) method=PUT path="$endpoint/vulnerability-alerts" payload='' ;;
        dependabot_updates) method=PUT path="$endpoint/automated-security-fixes" payload='' ;;
        merge) method=PATCH path=$endpoint payload=$merge_policy ;;
        codeql) method=PATCH path=$codeql_endpoint payload='{"state":"configured"}' ;;
        secret_scanning|secret_scanning_push_protection)
            method=PATCH path=$endpoint feature=$operation
            payload=$(jq -cn --arg feature "$feature" '{security_and_analysis:{($feature):{status:"enabled"}}}')
            ;;
        primary) method=POST path="$endpoint/rulesets" payload=$primary ;;
        secondary) method=POST path="$endpoint/rulesets" payload=$secondary ;;
        *) security_error 'Unknown planned change.' ;;
    esac
    local -a request=(--method "$method" "$path")
    if [[ -n $payload ]]; then request+=(--input -); fi
    # Recheck using a subshell so the reviewed plan and its read-back inputs stay intact.
    (security_assert_target)
    security_api "${request[@]}" <<<"$payload" >/dev/null ||
        security_error "$method $path failed or is unsupported. Inspect current state before retrying."
    if [[ $operation == codeql ]]; then
        # GitHub can accept default setup asynchronously.
        local attempt setup
        for attempt in 1 2 3 4 5; do
            setup=$(security_read "$codeql_endpoint")
            security_json '.state == "configured" or .state == "not-configured"' <<<"$setup"
            if jq -e '.state == "configured"' <<<"$setup" >/dev/null; then return; fi
            if [[ $attempt != 5 ]]; then sleep 2; fi
        done
        security_error 'CodeQL setup is not confirmed yet. Inspect GitHub and rerun verification before retrying apply.'
    fi
}

security_assert_target() {
    security_verify_owner
    [[ $owner_id == "$initial_identity" && $repository_id == "$initial_repository_id" &&
        $default_branch == "$initial_branch" && $(jq -r .visibility <<<"$repo_state") == "$visibility" ]] ||
        security_error 'Repository or owner identity changed during deployment.'
}

repository_security_main() {
    set +x
    set -euo pipefail
    local mode=$1 target='' requested_owner='' apply=false flag='' operation previous='' completed=0
    local endpoint repo_state repository_id default_branch owner_id root check_name check_app_id
    local primary secondary rulesets initial_identity initial_repository_id initial_branch
    local actions_endpoint actions_policy permissions_payload selected_payload visibility
    local actions_from_all applied_actions_from_all=false applied_actions_payload='' applied_actions_mode=''
    local selected_before_permissions applied_selected_before_permissions=''
    local codeql_endpoint merge_policy confirm_no_advanced_codeql=false
    local -a pending
    local manual_review=false incomplete=false
    shift
    while (($#)); do
        case $1 in
            --repo) [[ $# -ge 2 && -z $target ]] || security_error 'Specify one --repo OWNER/REPO.'; target=$2; shift ;;
            --owner) [[ $# -ge 2 && -z $requested_owner && -n $2 ]] || security_error 'Specify one --owner LOGIN.'; requested_owner=$2; shift ;;
            --confirm-manual-review)
                [[ $mode == verify && $manual_review == false ]] ||
                    security_error 'Conflicting or unsupported manual review confirmation.'
                manual_review=true
                ;;
            --confirm-no-advanced-codeql)
                [[ $mode == initialize && $confirm_no_advanced_codeql == false ]] ||
                    security_error 'Conflicting or unsupported CodeQL confirmation.'
                confirm_no_advanced_codeql=true
                ;;
            --dry-run|--apply)
                [[ $mode == initialize && -z $flag ]] || security_error 'Conflicting or unsupported execution mode.'
                flag=$1
                if [[ $1 == --apply ]]; then apply=true; fi
                ;;
            -h|--help) security_usage; return ;;
            *) security_error 'Unknown argument. See --help.' ;;
        esac
        shift
    done
    [[ $target =~ ^[a-zA-Z0-9][a-zA-Z0-9-]*/[a-zA-Z0-9_.-]+$ && ${target#*/} != . && ${target#*/} != .. ]] ||
        security_error 'An explicit GitHub.com target is required. Use --repo OWNER/REPO.'
    [[ -z $requested_owner || $requested_owner =~ ^[a-zA-Z0-9][a-zA-Z0-9-]*$ ]] ||
        security_error 'Invalid GitHub owner login.'
    command -v gh >/dev/null && command -v jq >/dev/null || security_error 'Install gh and jq.'
    root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
    endpoint="repos/$target"
    security_verify_owner
    actions_endpoint="$endpoint/actions/permissions"
    codeql_endpoint="$endpoint/code-scanning/default-setup"
    visibility=$(jq -er '.visibility | select(. == "public" or . == "private" or . == "internal")' <<<"$repo_state") ||
        security_unreadable 'Repository visibility is unreadable.'
    initial_identity=$owner_id initial_repository_id=$repository_id initial_branch=$default_branch
    security_load_policy
    printf 'Target: github.com/%s (default branch %s).\n' "$target" "$default_branch"
    security_check_baseline
    while :; do
        incomplete=false
        security_inspect
        if [[ -n $previous ]]; then
            for operation in "${pending[@]}"; do
                [[ $operation != "$previous" ]] || security_error 'Read-back did not confirm the requested change.'
            done
            # Optional security fields can disappear from the API response.
            if [[ $previous == secret_scanning* ]]; then
                jq -e --arg feature "$previous" '.security_and_analysis[$feature].status == "enabled"' \
                    <<<"$repo_state" >/dev/null || security_error 'Security feature read-back is unavailable.'
            fi
            printf 'Confirmed read-back for %s.\n' "$previous"
        fi
        if [[ $mode == verify ]]; then
            if (( ${#pending[@]} > 0 )); then security_error 'Managed settings differ from the approved baseline.'; fi
            if [[ $incomplete == true ]]; then return 2; fi
            printf 'Verified repository security policy.\n'
            return 0
        fi
        if (( ${#pending[@]} == 0 )); then
            printf 'Verified managed settings. See any owner-verification items above.\n'
            return
        fi
        if [[ $apply == false ]]; then printf 'Dry run complete.\n'; return; fi
        (( completed < 14 )) || security_error 'Repository settings changed during deployment. Review before retrying.'
        previous=${pending[0]}
        if [[ $previous == primary || $previous == secondary ]]; then
            security_check_baseline
        fi
        security_apply "$previous"
        completed=$((completed + 1))
        security_assert_target
    done
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    repository_security_main verify "$@"
fi
