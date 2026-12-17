#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0 OR ISC

# Fails if the static libcrypto built by aws-lc-fips-sys defines a global symbol without the
# crate's prefix. Such a symbol collides ("multiple definition of ...") when the crate is linked
# into the same binary as another aws-lc-fips-sys version or any other unprefixed AWS-LC build.
#
# Usage: scripts/tests/assert_fips_sys_prefixed_symbols.sh [LIBCRYPTO_ARCHIVE]
# Without an argument, builds aws-lc-fips-sys from source first (requires CMake and Go).
# Linux only: aws-lc-fips-sys builds a static library on x86_64 and aarch64 Linux.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ "$(uname -s)" != Linux ]]; then
  echo "This check requires Linux (ELF static archives)." >&2
  exit 1
fi

LINKS="$(sed -n -E 's/^links = "([^"]+)"$/\1/p' "${REPO_ROOT}/aws-lc-fips-sys/Cargo.toml")"
if [[ -z "${LINKS}" ]]; then
  echo "Unable to read the links key from aws-lc-fips-sys/Cargo.toml" >&2
  exit 1
fi
PREFIX="${LINKS}_"

if [[ $# -ge 1 ]]; then
  LIBCRYPTO="$1"
else
  TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}/fips-sys-prefix-check"
  unset AWS_LC_FIPS_SYS_NO_PREFIX
  export AWS_LC_FIPS_SYS_STATIC=1
  cargo build -p aws-lc-fips-sys --manifest-path "${REPO_ROOT}/Cargo.toml" --target-dir "${TARGET_DIR}"
  LIBCRYPTO="$(find "${TARGET_DIR}" -type f -name "lib${LINKS}_crypto.a" -printf '%T@ %p\n' | sort -n | tail -n 1 | cut -d ' ' -f 2-)"
fi

if [[ ! -f "${LIBCRYPTO}" ]]; then
  echo "Static libcrypto not found: '${LIBCRYPTO}'" >&2
  exit 1
fi

echo "Checking ${LIBCRYPTO} for globals without the '${PREFIX}' prefix"
# An nm failure or an empty symbol list must fail the check, not pass it with nothing to report.
if ! SYMBOLS="$(nm --defined-only --extern-only --format=just-symbols "${LIBCRYPTO}" | grep -v -E '^$|:$' | LC_ALL=C sort -u)" || [[ -z "${SYMBOLS}" ]]; then
  echo "FAILED: unable to list the global symbols in ${LIBCRYPTO}" >&2
  exit 1
fi
UNPREFIXED="$(grep -v "^${PREFIX}" <<<"${SYMBOLS}" || true)"

if [[ -n "${UNPREFIXED}" ]]; then
  echo "FAILED: $(wc -l <<<"${UNPREFIXED}") unprefixed global symbol(s):" >&2
  echo "${UNPREFIXED}" | sed 's/^/  /' >&2
  echo "Add them to the aws-lc-fips-sys symbol lists (see scripts/build/collect_symbols.sh)." >&2
  exit 1
fi

echo "PASSED: every global symbol has the '${PREFIX}' prefix."
