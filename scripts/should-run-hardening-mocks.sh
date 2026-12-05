#!/usr/bin/env bash
# Print false only for a verified change containing no paths outside the prose allowlist.

event=${1-}
base=${2-}
head=${3-}
forced=${4-}

run_mocks() {
    printf '%s\n' "$1" >&2
    printf 'true\n'
    exit 0
}

case "$event" in
    schedule|workflow_dispatch) run_mocks "Full mock suite requested by $event." ;;
    pull_request|push) ;;
    *) run_mocks 'Unknown event.' ;;
esac

commit_sha='^[0-9a-f]{40}$'
if [[ ! "$base" =~ $commit_sha || ! "$head" =~ $commit_sha ]] ||
    ! git cat-file -e "$base^{commit}" || ! git cat-file -e "$head^{commit}"; then
    run_mocks 'Change endpoints could not be verified.'
fi

if [[ "$event" == pull_request ]]; then
    if ! base=$(git merge-base --all "$base" "$head") || [[ ! "$base" =~ $commit_sha ]]; then
        run_mocks 'A unique pull request merge base could not be verified.'
    fi
elif [[ "$forced" != false ]] || ! git merge-base --is-ancestor "$base" "$head"; then
    run_mocks 'Push history could not be verified as a fast-forward.'
fi

# Disable rename detection so both sides of a move are checked independently.
# Use Git pathspecs so unusual filenames cannot affect how paths are parsed.
if git diff --quiet --no-renames --no-ext-diff --no-textconv --ignore-submodules=none \
    "$base" "$head" -- . ':(exclude,glob)docs/**/*.md' \
    ':(exclude,literal)README.md' ':(exclude,literal)CONTRIBUTING.md'; then
    printf 'false\n'
else
    run_mocks 'Relevant changes found or Git could not compare the revisions.'
fi
