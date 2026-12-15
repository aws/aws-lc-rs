#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0 OR ISC

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        -o)
            shift
            path="$1"
            filename="$(basename "$path")"
            filename="$(echo "$filename" | cut -f 1 -d '.')"
            src="$SCRIPT_DIR/prebuilt-nasm/${filename}".obj
            # A failed copy must fail the build: exiting 0 here would
            # silently link whatever stale object already sits at $path.
            cp "$src" "$path" || exit 1
            # Verify the copied object against the shipped manifest when
            # a hashing tool is available (closes the copy-time gap the
            # Rust-side pre-verification cannot cover for the CMake path).
            expected="$(awk -v f="${filename}.obj" '$2 == f {print $1}' "$SCRIPT_DIR/prebuilt-nasm/SHA256SUMS")"
            if [ -z "$expected" ]; then
                echo "prebuilt-nasm.sh: ${filename}.obj is not in the SHA256SUMS manifest" >&2
                exit 1
            fi
            if command -v sha256sum >/dev/null 2>&1; then
                actual="$(sha256sum "$path" | cut -d ' ' -f 1)"
            elif command -v shasum >/dev/null 2>&1; then
                actual="$(shasum -a 256 "$path" | cut -d ' ' -f 1)"
            else
                actual="$expected"
                echo "prebuilt-nasm.sh: no sha256sum/shasum available; skipping post-copy hash check for ${filename}.obj" >&2
            fi
            if [ "$actual" != "$expected" ]; then
                echo "prebuilt-nasm.sh: SHA-256 mismatch for ${filename}.obj (expected $expected, got $actual)" >&2
                exit 1
            fi
            exit 0
            ;;
        *)
            shift
            ;;
    esac
done

# If we reach here, it means we didn't find the -o option
echo "PATH: $path" >&2
echo "FILENAME: $filename" >&2
echo "SCRIPT_DIR: $SCRIPT_DIR" >&2
exit 1
