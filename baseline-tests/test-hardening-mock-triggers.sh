#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
git_dir=$(mktemp -d)
trap 'rm -rf -- "$git_dir"' EXIT
cd -- "$git_dir"

git init -q
git config user.name 'Mock trigger test'
git config user.email 'mock-trigger@example.invalid'
git config commit.gpgsign false

commit_path() {
    mkdir -p -- "$(dirname -- "$1")"
    printf '%s\n' "$2" > "$1"
    git add -- "$1"
    git commit -qm "$2"
    git rev-parse HEAD
}

expect() {
    local expected=$1 actual
    shift
    actual=$(bash "$root/scripts/should-run-hardening-mocks.sh" "$@")
    if [[ "$actual" != "$expected" ]]; then
        printf 'Expected %s, got %s for %s\n' "$expected" "$actual" "$*" >&2
        exit 1
    fi
}

initial=$(commit_path README.md 'Initial commit')
docs=$(commit_path docs/nested/guide.md 'Documentation only')
expect false pull_request "$initial" "$docs"
expect false push "$initial" "$docs" false
expect false push "$docs" "$docs" false

for path in scripts/check.sh tests/test_check.py config/repository-security.json \
    rulesets/protect.json .github/workflows/check.yml .github/dependabot.yml \
    requirements-dev.txt app/package-lock.json docs/tool.py; do
    base=$(git rev-parse HEAD)
    head=$(commit_path "$path" "Add $path")
    expect true pull_request "$base" "$head"
    expect true push "$base" "$head" false
done

# The PR is docs-only even though the target branch advanced with relevant changes.
expect false pull_request "$head" "$docs"
expect true push "$head" "$docs" false

# Moving a relevant file to an allowed path still changes the original path.
git mv scripts/check.sh docs/moved.md
git commit -qm 'Move script into documentation'
expect true pull_request "$head" "$(git rev-parse HEAD)"

expect true schedule
expect true workflow_dispatch
expect true unexpected_event
expect true push "$initial" "$docs" true
expect true push "$initial" "$docs"
expect true push 0000000000000000000000000000000000000000 "$docs" false
expect true pull_request "$initial" ''
expect true pull_request "$initial" ffffffffffffffffffffffffffffffffffffffff

# Simulate a Git diff failure after both endpoints have been verified.
real_git=$(command -v git)
mkdir bin
cat > bin/git <<'WRAPPER'
#!/usr/bin/env bash
if [[ "$1" == diff ]]; then
    exit 128
fi
exec "$MOCK_TRIGGER_REAL_GIT" "$@"
WRAPPER
chmod +x bin/git
PATH="$PWD/bin:$PATH" MOCK_TRIGGER_REAL_GIT="$real_git" expect true push "$initial" "$docs" false

git checkout -q --orphan unrelated
git rm -qrf .
unrelated=$(commit_path README.md 'Unrelated history')
expect true pull_request "$initial" "$unrelated"

printf '%s\n' 'Hardening mock trigger scenarios passed.'
