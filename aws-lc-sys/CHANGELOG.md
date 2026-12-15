# Changelog

All notable changes to this crate are documented here.

## Unreleased

### Fixed: unnecessary full rebuilds of libcrypto (`cc` builder)

- **Archive freshness skip.** `cc` recompiles every file it is handed on
  each build-script run, so previously *any* rerun re-compiled all ~394
  translation units (~28 s at 12 jobs in local measurement), even when no
  input had changed. The `cc` builder now records a stamp
  (`.aws-lc-sys-cc-build-stamp` in `OUT_DIR`) hashing the profile,
  feature-derived defines, compiler/flag environment, and a builder-logic
  version, and reuses the existing archive when the stamp matches and no
  watched input file is newer than the archive. A rerun with unchanged
  inputs now completes in ~1–2 s (build-script recompile only).
- **Narrowed `cargo:rerun-if-changed`.** `emit_source_build_metadata` no
  longer watches all of `aws-lc/`. It watches only the trees that can
  affect the compiled library (`aws-lc/crypto`, `aws-lc/include`,
  `aws-lc/third_party`, compiler-feature tests, CMake inputs,
  `generated-include/`, `include/`). Touching unrelated files such as
  `aws-lc/LICENSE` or docs no longer reruns the build script at all
  (measured: 29 s → 0.02 s).

### Fixed: `cc` builds now define `NDEBUG` when optimized

Optimized `cc` builds previously left `assert()` and `AWSLC_ASSERT` checks
compiled in (the release archive contained `__assert_fail` references),
unlike CMake Release/RelWithDebInfo builds, which define `NDEBUG`. The
`cc` builder now defines `NDEBUG=1` whenever `OPT_LEVEL != 0`, matching
CMake semantics; Cargo's dev profile (`opt-level=0`) keeps assertions,
like a CMake Debug build. Jitterentropy's separate `-O0` sub-build is
unaffected.

### Improved: CMake builds prefer Ninja when available

When no `CMAKE_GENERATOR` is requested and a `ninja` executable is on
`PATH`, non-Windows CMake builds now select the Ninja generator instead
of Make (lower startup/scheduling overhead for several hundred
translation units, direct jobserver support). Windows generator
selection is unchanged.

### Improved: s2n-bignum and NASM sub-builds overlap

The `cc` builder's s2n-bignum and NASM sub-builds now run concurrently
instead of sequentially. The jitterentropy sub-build remains sequential
after both because its CFLAGS guards mutate the process environment.

### Added: builder unit tests for the above

`should_define_ndebug`, `newest_mtime_under`, and build-stamp
invalidation on `CFLAGS`/library-name changes are covered by new unit
tests in `builder/cc_builder.rs` (run via the `builder-test` crate).

### Notes for users (no code change)

- **Clean-build cost is inherent**: ~394 C/asm translation units are
  compiled per profile × feature-set × target. Link a system-installed
  AWS-LC (`AWS_LC_SYS_SYSTEM_DIR`, see README) to skip it entirely, or
  cache the target directory in CI.
- **`ssl`/`fips`/`bindgen` features are much slower to build** (~2.5× in
  local measurement for `ssl`): they force CMake + a full bindgen run
  instead of the `cc` builder + pregenerated bindings.
- **`opt-level = "s"/"z"` silently enables `OPENSSL_SMALL`**, which drops
  EC precomputed tables and AVX-512 assembly (EC P-384 sign measured
  ~5–6× slower). Set `AWS_LC_SYS_SMALL=0` to opt out.
- **First RNG call per thread costs ~50 ms** with jitterentropy enabled
  (measured: 44–51 ms idle vs 0.1 ms with
  `AWS_LC_SYS_NO_JITTER_ENTROPY=1`; the opt-out still seeds from OS
  entropy). Warm up worker threads at startup if cold-start latency
  matters. Do not disable jitterentropy where FIPS/entropy policy
  requires it.

### Known issues in the vendored AWS-LC C library (not addressed here)

- `crypto/fipsmodule/bcm.c` amalgamates 127 C files into one translation
  unit; it is the serial critical path of any build (~15 s at `-O3` on
  the measurement machine) regardless of job count.
- Every translation unit parses the 4,198-line
  `boringssl_prefix_symbols.h` (default symbol-prefix build).
- Jitterentropy seed collection is deliberately ~50–100 ms of
  timer/memory-latency sampling per thread DRBG instantiation; see the
  user note above.
