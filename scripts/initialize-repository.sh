#!/usr/bin/env bash
set +x
set -euo pipefail

# Share policy checks and read-back logic with the standalone verifier.
source "$(dirname -- "${BASH_SOURCE[0]}")/verify-repository.sh"
repository_security_main initialize "$@"
