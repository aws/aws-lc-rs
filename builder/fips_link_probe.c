// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// Build-time FIPS probe for the system-library path.
//
// The exit code below must stay in sync with FIPS_MODE_OFF_EXIT_CODE in
// builder/fips_probe.rs.

#include <openssl/crypto.h>

// Not declared in public headers; exported only by FIPS builds.
extern int BORINGSSL_integrity_test(void);

int main(void) {
    // Check the integrity test explicitly (exit 43 is treated by the
    // build script as an unexpected-exit verification failure); do not
    // rely solely on the library constructor to surface a failed
    // self-test. Returns 1 on success, 0 on failure.
    if (BORINGSSL_integrity_test() != 1) {
        return 43;
    }
    return FIPS_mode() ? 0 : 42;
}
