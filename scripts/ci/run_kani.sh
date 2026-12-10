#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0 OR ISC
set -euo pipefail

# Verifies the Kani proof harnesses in aws-lc-rs. See VERIFICATION.md.
# Needs the Kani release pinned in analysis.yml. Arguments are passed on to `cargo kani`,
# for example `--harness counter32` to verify a subset.
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

log="$(mktemp)"
trap 'rm -f "${log}"' EXIT

# `-Z stubbing` lets harnesses replace AWS-LC functions with the models in src/kani_stubs.rs.
# pipefail preserves Kani's exit code through tee.
cargo kani -p aws-lc-rs -Z stubbing --output-format terse -j "$@" 2>&1 | tee "${log}"

# A renamed harness or a changed filter must not turn this check into a zero-harness pass.
if ! grep -Eq '^Complete - [1-9][0-9]* successfully verified harnesses, 0 failures' "${log}"; then
    echo "Kani did not report any verified harnesses." >&2
    exit 1
fi
