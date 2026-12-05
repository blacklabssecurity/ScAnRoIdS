#!/usr/bin/env bash

# Secure Development Baseline
# Maintainer: BlackLabsSecurity
# Version: 1.0
# Purpose: Language-independent repository baseline validation.
#
# This script performs local repository validation.
# It does not verify remote GitHub administrative settings,
# detect all secrets, or enforce owner-only merging.

set -euo pipefail

export LC_ALL=C

PASS_COUNT=0
FAIL_COUNT=0

# ----------------------------------------------------------
# Reporting functions
# ----------------------------------------------------------

section() {
    printf '\n%s\n' "=================================================="
    printf '%s\n' "$1"
    printf '%s\n' "=================================================="
}

pass() {
    printf '[PASS] %s\n' "$1"
    PASS_COUNT=$((PASS_COUNT + 1))
}

fail() {
    printf '[FAIL] %s\n' "$1"
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

info() {
    printf '[INFO] %s\n' "$1"
}

require_file() {
    local file="$1"

    if [[ -f "$file" && -s "$file" && ! -L "$file" ]]; then
        if git ls-files --error-unmatch -- "$file" \
            >/dev/null 2>&1; then
            pass "Required tracked file exists: $file"
        else
            fail "Required file is not tracked: $file"
        fi
    else
        fail "Required file missing, empty or symbolic link: $file"
    fi
}

require_pattern() {
    local file="$1"
    local pattern="$2"
    local description="$3"

    if [[ -f "$file" && ! -L "$file" ]] &&
        grep -Eq -- "$pattern" "$file"; then
        pass "$description"
    else
        fail "$description"
    fi
}

check_ignored() {
    local path="$1"
    local status=0

    git check-ignore --no-index --quiet -- "$path" ||
        status=$?

    case "$status" in
        0)
            pass "Sensitive or generated path ignored: $path"
            ;;
        1)
            fail "Expected ignored path is not ignored: $path"
            ;;
        *)
            fail "Unable to evaluate ignore rules: $path"
            ;;
    esac
}

check_not_ignored() {
    local path="$1"
    local status=0

    git check-ignore --no-index --quiet -- "$path" ||
        status=$?

    case "$status" in
        0)
            fail "Required development file is ignored: $path"
            ;;
        1)
            pass "Required development file not ignored: $path"
            ;;
        *)
            fail "Unable to evaluate ignore rules: $path"
            ;;
    esac
}

# ----------------------------------------------------------
# 1. Execution environment
# ----------------------------------------------------------

section "1. Execution Environment"

if ! command -v git >/dev/null 2>&1; then
    printf '[ERROR] Git is required.\n' >&2
    exit 1
fi

if ! command -v grep >/dev/null 2>&1; then
    printf '[ERROR] grep is required.\n' >&2
    exit 1
fi

if ! REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)"; then
    printf '[ERROR] No Git repository detected.\n' >&2
    exit 1
fi

cd -- "$REPO_ROOT"

pass "Git repository detected"

info "Secure Development Baseline Validator v1.0"

# ----------------------------------------------------------
# 2. Required repository files
# ----------------------------------------------------------

section "2. Required Repository Files"

REQUIRED_FILES=(
    "README.md"
    "AGENTS.md"
    "SECURITY.md"
    "CONTRIBUTING.md"
    "LICENSE"
    ".gitignore"
    ".editorconfig"
    ".github/CODEOWNERS"
    ".github/pull_request_template.md"
    "docs/BRANCH-PROTECTION.md"
    "docs/CODEX-WORKFLOW.md"
    "docs/SECURITY-ARCHITECTURE.md"
    "docs/INCIDENT-RESPONSE.md"
    "scripts/validate-baseline.sh"
)

for file in "${REQUIRED_FILES[@]}"; do
    require_file "$file"
done

# ----------------------------------------------------------
# 3. CODEOWNERS structure
# ----------------------------------------------------------

section "3. CODEOWNERS Configuration"

CODEOWNERS_FILE=".github/CODEOWNERS"

OWNER_PATTERN='@[[:alnum:]][[:alnum:]_-]*(/[[:alnum:]_-]+)?'

require_pattern \
    "$CODEOWNERS_FILE" \
    "^[[:space:]]*\\*[[:space:]]+${OWNER_PATTERN}([[:space:]]|$)" \
    "Default CODEOWNERS entry exists"

require_pattern \
    "$CODEOWNERS_FILE" \
    "^/\\.github/[[:space:]]+${OWNER_PATTERN}([[:space:]]|$)" \
    "GitHub configuration has explicit code ownership"

require_pattern \
    "$CODEOWNERS_FILE" \
    "^/AGENTS\\.md[[:space:]]+${OWNER_PATTERN}([[:space:]]|$)" \
    "AGENTS.md has explicit code ownership"

require_pattern \
    "$CODEOWNERS_FILE" \
    "^/SECURITY\\.md[[:space:]]+${OWNER_PATTERN}([[:space:]]|$)" \
    "SECURITY.md has explicit code ownership"

info "CODEOWNERS checks validate structure only."
info "GitHub must verify actual owner eligibility and permissions."

# ----------------------------------------------------------
# 4. Pull request template
# ----------------------------------------------------------

section "4. Pull Request Template"

PR_TEMPLATE=".github/pull_request_template.md"

PR_SECTIONS=(
    "Change Summary"
    "Reason for Change"
    "Related Issue or Task"
    "Files Modified"
    "Implementation Details"
    "Testing and Validation"
    "Security Considerations"
    "Dependency Changes"
    "Compatibility and Breaking Changes"
    "Documentation Changes"
    "Rollback Considerations"
    "Contributor Checklist"
    "Repository Owner Review"
)

for heading in "${PR_SECTIONS[@]}"; do
    require_pattern \
        "$PR_TEMPLATE" \
        "^##[[:space:]]+${heading}[[:space:]]*$" \
        "Pull request section present: $heading"
done

info "Owner review checklists are procedural controls."
info "Checklist completion does not enforce merge authorization."

# ----------------------------------------------------------
# 5. Git ignore behavior
# ----------------------------------------------------------

section "5. Git Ignore Protection"

IGNORED_PATHS=(
    ".env"
    ".env.local"
    ".env.production"
    "test-private.key"
    "test-private.pem"
    "test-certificate.p12"
    "test-certificate.pfx"
    "credentials.json"
    "secrets/example.txt"
    ".venv/example.txt"
    "venv/example.txt"
    "node_modules/example.js"
    "__pycache__/example.pyc"
    ".pytest_cache/example.txt"
    "dist/example.txt"
    "build/example.txt"
    "coverage/example.txt"
    "test-output.log"
)

for path in "${IGNORED_PATHS[@]}"; do
    check_ignored "$path"
done

NOT_IGNORED_PATHS=(
    ".env.example"
    ".env.sample"
    "package-lock.json"
    "yarn.lock"
    "pnpm-lock.yaml"
    "poetry.lock"
    "Pipfile.lock"
    "uv.lock"
    "Cargo.lock"
    "composer.lock"
    "go.sum"
    "AGENTS.md"
    "SECURITY.md"
    ".github/CODEOWNERS"
    ".github/workflows/baseline-validation.yml"
    "scripts/validate-baseline.sh"
)

for path in "${NOT_IGNORED_PATHS[@]}"; do
    check_not_ignored "$path"
done

info "Synthetic path names only; no credentials were created."
info "Git ignore rules do not prevent forced file addition."
info "Git ignore rules do not remove previously tracked secrets."

# ----------------------------------------------------------
# 6. EditorConfig baseline
# ----------------------------------------------------------

section "6. EditorConfig Configuration"

require_pattern \
    ".editorconfig" \
    '^root[[:space:]]*=[[:space:]]*true[[:space:]]*$' \
    "EditorConfig root enabled"

require_pattern \
    ".editorconfig" \
    '^charset[[:space:]]*=[[:space:]]*utf-8[[:space:]]*$' \
    "UTF-8 character encoding configured"

require_pattern \
    ".editorconfig" \
    '^end_of_line[[:space:]]*=[[:space:]]*lf[[:space:]]*$' \
    "LF line endings configured"

require_pattern \
    ".editorconfig" \
    '^insert_final_newline[[:space:]]*=[[:space:]]*true[[:space:]]*$' \
    "Final newline requirement configured"

require_pattern \
    ".editorconfig" \
    '^trim_trailing_whitespace[[:space:]]*=[[:space:]]*true[[:space:]]*$' \
    "Trailing whitespace trimming configured"

info "These checks verify baseline settings, not complete EditorConfig syntax."

# ----------------------------------------------------------
# 7. License
# ----------------------------------------------------------

section "7. Repository License"

require_pattern \
    "LICENSE" \
    '^MIT License[[:space:]]*$' \
    "MIT License identified"

require_pattern \
    "LICENSE" \
    '^Copyright \(c\)[[:space:]]+[0-9]{4}[[:space:]]+[^[:space:]]' \
    "Copyright notice present"

require_pattern \
    "LICENSE" \
    'Permission is hereby granted' \
    "License permission statement present"

require_pattern \
    "LICENSE" \
    'THE SOFTWARE IS PROVIDED "AS IS"' \
    "License warranty disclaimer present"

info "License checks verify expected markers, not legal completeness."

# ----------------------------------------------------------
# 8. Script syntax and Git integrity
# ----------------------------------------------------------

section "8. Script Syntax and Git Integrity"

if bash -n scripts/validate-baseline.sh; then
    pass "Baseline validation script syntax"
else
    fail "Baseline validation script contains syntax errors"
fi

if git diff --check && git diff --cached --check; then
    pass "Working tree and staged diff whitespace checks"
else
    fail "Whitespace errors detected in local changes"
fi

# Optional argument: trusted base commit or branch reference.
# In CI, the workflow may provide the pull request base SHA.

if [[ $# -gt 0 ]]; then
    if [[ $# -ne 1 ]]; then
        fail "Expected no more than one base revision argument"
    elif BASE_COMMIT="$(git rev-parse \
        --verify --end-of-options "${1}^{commit}" 2>/dev/null)"; then

        if git diff --check "$BASE_COMMIT"...HEAD --; then
            pass "Proposed commit diff whitespace checks"
        else
            fail "Proposed commit diff validation failed"
        fi
    else
        fail "Provided base revision is unavailable or invalid"
    fi
else
    info "Committed change comparison skipped: no base revision provided."
fi

# ----------------------------------------------------------
# 9. Validation limitations
# ----------------------------------------------------------

section "9. Validation Limitations"

info "This validator performs local baseline checks only."
info "The following controls require separate verification:"
info "- GitHub repository permissions"
info "- Branch protection and rulesets"
info "- Effective CODEOWNERS eligibility"
info "- Owner-only merge restrictions"
info "- GitHub Actions administrative settings"
info "- Secret scanning and push protection"
info "- Dependency vulnerability scanning"
info "- Codex integration permissions"
info "- Application-specific security testing"

# ----------------------------------------------------------
# 10. Final validation results
# ----------------------------------------------------------

section "10. Validation Summary"

TOTAL_COUNT=$((PASS_COUNT + FAIL_COUNT))

printf 'Total checks: %s\n' "$TOTAL_COUNT"
printf 'Passed:       %s\n' "$PASS_COUNT"
printf 'Failed:       %s\n' "$FAIL_COUNT"

if [[ "$FAIL_COUNT" -gt 0 ]]; then
    printf '\nRESULT: BASELINE VALIDATION FAILED\n'
    exit 1
fi

printf '\nRESULT: BASELINE VALIDATION PASSED\n'
exit 0
