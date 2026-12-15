// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Support for linking against a system-installed AWS-LC library.
//!
//! Activated when `<crate>_SYSTEM_DIR` (e.g. `AWS_LC_SYS_SYSTEM_DIR`) is set.
//! Two entry points are invoked from the build script: `check_dependencies`
//! locates and resolves the libraries, and `link()` then validates the
//! include directory, checks the installed version against the bundled
//! one, locates the bindings, copies them into `OUT_DIR`, and emits the
//! appropriate `cargo:` directives.

use crate::fips_probe::{compile_fips_probe, verify_fips_install};
use crate::{
    copy_writable, crate_env_var_name, emit_warning, is_fips_build, is_fips_crate,
    is_static_library, is_unstable, link_fips_runtime_check, out_dir, target_env, target_os,
    use_out_dir_bindings, Builder, OutputLibType,
};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

/// Resolved on-disk locations for a system AWS-LC.
///
/// Prefix-based discovery (explicit `*_SYSTEM_DIR`, `OPENSSL_DIR`, default
/// prefixes) derives every field from a single install prefix via
/// [`InstallLayout::from_prefix`]. Sources that yield *independent* locations
/// — pkg-config, the `OPENSSL_INCLUDE_DIR`/`OPENSSL_LIB_DIR` split, multiarch
/// library directories such as `/usr/lib/<triple>` — populate the fields
/// directly via [`InstallLayout::from_paths`].
pub(crate) struct InstallLayout {
    /// Directory passed to the compiler with `-I`; contains `openssl/base.h`.
    include_dir: PathBuf,
    /// Library search directories, highest priority first.
    lib_dirs: Vec<PathBuf>,
    /// Prefix under which conventional bindings live
    /// (`<prefix>/share/rust/aws_lc_bindings.rs`), when discovery could
    /// determine one. `None` means only an explicit `SYSTEM_BINDINGS` override
    /// can supply bindings.
    bindings_prefix: Option<PathBuf>,
    /// Representative directory used in diagnostics and recorded as the active
    /// system install once adopted: the install prefix when known, otherwise
    /// the include directory.
    marker_dir: PathBuf,
}

/// Subdirectory of `<prefix>/include` holding AWS-LC's headers in its
/// cohabiting layout, which `-DENABLE_DIST_PKG=ON` installs so AWS-LC can share
/// a prefix with OpenSSL. That layout is always paired with `-awslc`-suffixed
/// library names (see `COHABITING_CRYPTO_LIB_CANDIDATES`).
const COHABITING_INCLUDE_SUBDIR: &str = "aws-lc";

/// Returns `true` when `include_dir` is a cohabiting `<prefix>/include/aws-lc`.
pub(crate) fn is_cohabiting_include_dir(include_dir: &Path) -> bool {
    include_dir.file_name().and_then(|name| name.to_str()) == Some(COHABITING_INCLUDE_SUBDIR)
        && include_dir
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            == Some("include")
}

/// Header directory for an install prefix: the cohabiting
/// `<prefix>/include/aws-lc` when it holds `openssl/base.h`, otherwise
/// `<prefix>/include`. The cohabiting directory wins because, in a prefix
/// shared with OpenSSL, `<prefix>/include/openssl` holds OpenSSL's headers.
pub(crate) fn prefix_include_dir(prefix: &Path) -> PathBuf {
    let include_dir = prefix.join("include");
    let cohabiting = include_dir.join(COHABITING_INCLUDE_SUBDIR);
    if cohabiting.join("openssl").join("base.h").is_file() {
        cohabiting
    } else {
        include_dir
    }
}

impl InstallLayout {
    /// Layout for a conventional single-prefix install: headers at
    /// `<prefix>/include` (or the cohabiting `<prefix>/include/aws-lc`, see
    /// [`prefix_include_dir`]), libraries under `<prefix>/lib64` (preferred on
    /// 64-bit targets when present) then `<prefix>/lib`, bindings under
    /// `<prefix>/share/rust`.
    pub(crate) fn from_prefix(prefix: PathBuf) -> Self {
        let include_dir = prefix_include_dir(&prefix);
        let mut lib_dirs = Vec::new();
        // Cargo always sets CARGO_CFG_TARGET_POINTER_WIDTH for build scripts.
        let target_is_64bit =
            std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").is_ok_and(|w| w == "64");
        let lib64 = prefix.join("lib64");
        if target_is_64bit && lib64.exists() {
            lib_dirs.push(lib64);
        }
        lib_dirs.push(prefix.join("lib"));
        Self {
            include_dir,
            lib_dirs,
            bindings_prefix: Some(prefix.clone()),
            marker_dir: prefix,
        }
    }

    /// Layout for independently-located headers and libraries. `bindings_prefix`
    /// is where `share/rust/aws_lc_bindings.rs` is expected (e.g. derived from a
    /// pkg-config include path or the `OPENSSL_INCLUDE_DIR` install layout).
    pub(crate) fn from_paths(
        include_dir: PathBuf,
        lib_dirs: Vec<PathBuf>,
        bindings_prefix: Option<PathBuf>,
    ) -> Self {
        let marker_dir = bindings_prefix
            .clone()
            .unwrap_or_else(|| include_dir.clone());
        Self {
            include_dir,
            lib_dirs,
            bindings_prefix,
            marker_dir,
        }
    }

    /// Candidate libcrypto and libssl names for this layout, in preference
    /// order.
    fn lib_candidates(&self) -> (&'static [&'static str], &'static [&'static str]) {
        if is_cohabiting_include_dir(&self.include_dir) {
            (
                COHABITING_CRYPTO_LIB_CANDIDATES,
                COHABITING_SSL_LIB_CANDIDATES,
            )
        } else {
            (CRYPTO_LIB_CANDIDATES, SSL_LIB_CANDIDATES)
        }
    }
}

pub(crate) struct SystemLib {
    pub manifest_dir: PathBuf,
    layout: InstallLayout,
    pub bindings_file: Option<PathBuf>,
    pub skip_version_check: bool,
    pub crypto_lib: RefCell<Option<ResolvedLib>>,
    pub ssl_lib: RefCell<Option<ResolvedLib>>,
    /// Memoizes the bindings path resolved by `validate`, which doubles as a
    /// "validation already succeeded" marker. Auto-detection probes an install
    /// (running `validate`) and, on success, links the *same* instance; this
    /// cache prevents the subsequent `link` from repeating the version check,
    /// bindings lookup, and — most importantly — re-compiling and re-running
    /// the FIPS probe binary.
    validated_bindings: RefCell<Option<PathBuf>>,
    /// Memoizes the FIPS module version resolved by `validate`, so `link`
    /// need not re-parse `base.h`. `None` until resolved (or when
    /// `skip_version_check` bypassed resolution).
    fips_version: RefCell<Option<u32>>,
    /// Whether FIPS validation may *execute* a probe linked against this
    /// candidate. Explicit `SYSTEM_DIR` installs (user-named, trusted)
    /// default to `true`; auto-detected candidates set `false` and are
    /// link-probed only, so discovery never runs untrusted constructors.
    execute_fips_probe: std::cell::Cell<bool>,
}

impl SystemLib {
    /// Constructs a `SystemLib` from a single install prefix. Used by the
    /// explicit `*_SYSTEM_DIR` path and by prefix-based auto-detection.
    pub(crate) fn new(
        manifest_dir: PathBuf,
        install_dir: PathBuf,
        bindings_file: Option<PathBuf>,
        skip_version_check: bool,
    ) -> Self {
        Self::from_layout(
            manifest_dir,
            InstallLayout::from_prefix(install_dir),
            bindings_file,
            skip_version_check,
        )
    }

    /// Constructs a `SystemLib` from an already-resolved [`InstallLayout`].
    /// Used by auto-detection sources that locate headers and libraries
    /// independently (pkg-config, `OPENSSL_INCLUDE_DIR`/`OPENSSL_LIB_DIR`).
    pub(crate) fn from_layout(
        manifest_dir: PathBuf,
        layout: InstallLayout,
        bindings_file: Option<PathBuf>,
        skip_version_check: bool,
    ) -> Self {
        Self {
            manifest_dir,
            layout,
            bindings_file,
            skip_version_check,
            crypto_lib: RefCell::new(None),
            ssl_lib: RefCell::new(None),
            validated_bindings: RefCell::new(None),
            fips_version: RefCell::new(None),
            execute_fips_probe: std::cell::Cell::new(true),
        }
    }

    pub(crate) fn set_execute_fips_probe(&self, execute: bool) {
        self.execute_fips_probe.set(execute);
    }

    /// The directory to record (via `set_system_dir`) once this install is
    /// adopted, so downstream consumers of `get_system_dir_path` agree a system
    /// library is in use.
    pub(crate) fn marker_dir(&self) -> &Path {
        &self.layout.marker_dir
    }
}

/// A resolved library file: the name to pass to the linker and its on-disk path.
pub(crate) struct ResolvedLib {
    pub lib_type: OutputLibType,
    /// The bare library name passed to `rustc-link-lib` (e.g. `"crypto"`).
    pub name: String,
    /// Full path to the library file (used for `rerun-if-changed`).
    pub path: PathBuf,
}

impl Builder for SystemLib {
    fn check_dependencies(&self) -> Result<(), String> {
        let requested_lib_type = is_static_library().map(|stc| {
            if stc {
                OutputLibType::Static
            } else {
                OutputLibType::Dynamic
            }
        });
        // Resolve crypto and (optionally) ssl in the same lib_dir, so we don't
        // commit to a lib_dir for crypto only to discover ssl is missing there
        // when it lives in the alternate dir.
        //
        // Track the most-informative error we encounter so that when no
        // candidate lib_dir works we surface the actionable resolver error
        let mut last_err: Option<String> = None;
        let (crypto_candidates, ssl_candidates) = self.layout.lib_candidates();
        for lib_dir in &self.layout.lib_dirs {
            let crypto_lib = match resolve_library(
                lib_dir.as_path(),
                requested_lib_type,
                "crypto",
                crypto_candidates,
            ) {
                Ok(lib) => lib,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            if cfg!(feature = "ssl") {
                let ssl_lib = match resolve_library(
                    lib_dir.as_path(),
                    requested_lib_type,
                    "ssl",
                    ssl_candidates,
                ) {
                    Ok(lib) => lib,
                    Err(e) => {
                        last_err = Some(e);
                        continue;
                    }
                };
                self.ssl_lib.replace(Some(ssl_lib));
            }
            self.crypto_lib.replace(Some(crypto_lib));
            return Ok(());
        }
        Err(last_err.unwrap_or_else(|| {
            format!(
                "AWS-LC libcrypto{ssl} not found under {dirs}",
                ssl = if cfg!(feature = "ssl") { "/libssl" } else { "" },
                dirs = self
                    .layout
                    .lib_dirs
                    .iter()
                    .map(|d| d.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        }))
    }

    fn build(&self) -> Result<(), String> {
        self.link()
    }

    fn name(&self) -> &'static str {
        "System Library"
    }
}

impl SystemLib {
    /// Performs every *non-emitting* check required before linking against the
    /// resolved install, returning the path to the pre-generated bindings to
    /// use. In order, it: confirms the include directory exists, verifies the
    /// AWS-LC marker and enforces the version / FIPS-version floor (unless
    /// skipped), locates the bindings, and — for FIPS builds — verifies the
    /// FIPS module.
    ///
    /// This is the single source of truth for "is this install suitable?".
    /// Both the fatal explicit path (via `link`) and the non-fatal
    /// auto-detection path (via `probe`) route through here, so the two can
    /// never diverge — a probe that succeeds guarantees the subsequent link
    /// will not fail validation. The result is memoized so a probe followed by
    /// a link does not repeat the work (notably the FIPS probe).
    ///
    /// `check_dependencies` must have run first to resolve the libraries.
    fn validate(&self) -> Result<PathBuf, String> {
        if let Some(bindings) = self.validated_bindings.borrow().clone() {
            return Ok(bindings);
        }

        let crypto_lib = self.crypto_lib.borrow();
        let crypto_lib = crypto_lib
            .as_ref()
            .expect("check_dependencies must run first");
        let lib_dir = crypto_lib
            .path
            .parent()
            .ok_or("libcrypto parent directory not found")?;
        let include_dir = &self.layout.include_dir;
        if !include_dir.exists() {
            return Err(format!(
                "Include directory not found: {}\n\
                 Verify the AWS-LC headers exist (via {}, OPENSSL_DIR, or \
                 OPENSSL_INCLUDE_DIR).",
                include_dir.display(),
                crate_env_var_name("SYSTEM_DIR"),
            ));
        }

        if self.skip_version_check {
            emit_warning("Skipping AWS-LC version compatibility check.");
            read_and_validate_base_h(include_dir)?;
        } else if is_fips_build() {
            // FIPS gates on the FIPS module version (see MINIMUM_FIPS_VERSION),
            // not the library version string.
            let fips_version = validate_and_resolve_fips_version(include_dir)?;
            self.fips_version.replace(Some(fips_version));
            if fips_version < MINIMUM_FIPS_VERSION {
                return Err(format!(
                    "AWS-LC FIPS module version too old: installed FIPS version {fips_version} < \
                     minimum supported {MINIMUM_FIPS_VERSION}.\n\
                     Please use a newer AWS-LC FIPS build or unset {} to build from source.\n\
                     To bypass this check (not recommended), set {}=1",
                    crate_env_var_name("SYSTEM_DIR"),
                    crate_env_var_name("SYSTEM_SKIP_VERSION_CHECK"),
                ));
            }
        } else {
            let version = validate_and_extract_version(include_dir)?;
            let minimum = minimum_aws_lc_version();
            if !version_at_least(&version, minimum)? {
                // Point out when the stricter `unstable` floor is the reason,
                // since disabling that feature may be an option for the user.
                let qualifier = if is_unstable() {
                    format!(
                        " (required by the `unstable` feature; \
                         {MINIMUM_AWS_LC_VERSION} without it)"
                    )
                } else {
                    String::new()
                };
                return Err(format!(
                    "AWS-LC version too old: installed {version} < minimum supported \
                     {minimum}{qualifier}.\n\
                     Please upgrade AWS-LC or unset {} to build from source.\n\
                     To bypass this check (not recommended), set {}=1",
                    crate_env_var_name("SYSTEM_DIR"),
                    crate_env_var_name("SYSTEM_SKIP_VERSION_CHECK"),
                ));
            }
        }

        let bindings =
            resolve_bindings(self.layout.bindings_prefix.as_deref(), &self.bindings_file)?;

        // Tie the bindings file to the actual library: a mismatched pair
        // (bindings generated for a different AWS-LC version/ABI than the
        // `.so`/`.a` being linked) otherwise surfaces only as struct-layout
        // corruption or undefined-symbol failures at application runtime.
        verify_bindings_match_library(
            &bindings,
            &crypto_lib.path,
            include_dir,
            self.skip_version_check,
        )?;

        if is_fips_build() {
            if self.execute_fips_probe.get() {
                // Explicitly named (trusted) install: compile, link, and
                // run the probe. The matching startup self-check link
                // directive is emitted in `link`.
                verify_fips_install(
                    self.manifest_dir.as_path(),
                    include_dir,
                    crypto_lib,
                    lib_dir,
                )?;
            } else {
                // Auto-detected candidate: link-probe only. Linking does
                // not execute the candidate's constructors; running the
                // probe is reserved for explicitly named installs. The
                // startup self-check linked in `link` still asserts FIPS
                // mode at process startup.
                let probe_exec = compile_fips_probe(
                    self.manifest_dir.as_path(),
                    include_dir,
                    crypto_lib,
                    lib_dir,
                )?;
                let _ = std::fs::remove_file(&probe_exec);
                emit_warning(
                    "Auto-detected FIPS candidate link-probed but not executed \
                     during detection; execution is reserved for explicit \
                     SYSTEM_DIR installs.",
                );
            }
        }

        self.validated_bindings.replace(Some(bindings.clone()));
        Ok(bindings)
    }

    /// Non-fatally checks whether this install is suitable to link against. It
    /// resolves the libraries and runs the exact same validation `link` relies
    /// on, but emits no `cargo:` directives. Auto-detection treats any `Err`
    /// as "not suitable — fall back to a source build" rather than a hard
    /// error.
    pub(crate) fn probe(&self) -> Result<(), String> {
        self.check_dependencies()?;
        self.validate().map(|_| ())
    }

    /// Emits the `cargo:` directives needed to link against the
    /// system-installed AWS-LC.
    pub(crate) fn link(&self) -> Result<(), String> {
        let bindings = self.validate()?;

        let crypto_lib = self.crypto_lib.borrow();
        let crypto_lib = crypto_lib
            .as_ref()
            .expect("check_dependencies must run first");
        let lib_dir = crypto_lib
            .path
            .parent()
            .ok_or("libcrypto parent directory not found")?;
        let include_dir = &self.layout.include_dir;

        copy_writable(&bindings, &out_dir().join("bindings.rs"))?;
        println!("cargo:rerun-if-changed={}", bindings.display());
        emit_warning(format!(
            "Using pre-generated bindings from: {}",
            bindings.display()
        ));
        use_out_dir_bindings();

        emit_warning(format!(
            "Using system-installed AWS-LC from: {}",
            self.layout.marker_dir.display()
        ));

        if is_fips_crate() {
            // Only aws-lc-fips-sys consumes the generated constant; a
            // FIPS aws-lc-sys build reports 0.
            let fips_version = if let Some(version) = *self.fips_version.borrow() {
                version
            } else {
                emit_warning(
                    "AWS-LC version check skipped; aws_lc_rs::fips_version() will report None.",
                );
                0
            };
            write_fips_version(fips_version)?;
        }
        if is_fips_build() {
            // The FIPS module itself was already verified in `validate`; here
            // we only add the startup self-check.
            link_fips_runtime_check(self.manifest_dir.as_path(), include_dir)?;
        }

        self.emit_link_directives(crypto_lib, include_dir, lib_dir);
        Ok(())
    }

    fn emit_link_directives(&self, crypto_lib: &ResolvedLib, include_dir: &Path, lib_dir: &Path) {
        let optional_ssl_lib = self.ssl_lib.borrow();
        let kind = crypto_lib.lib_type.rust_lib_type();
        println!("cargo:rustc-link-search=native={}", lib_dir.display());
        println!("cargo:libdir={}", lib_dir.display());
        println!("cargo:libcrypto={}", crypto_lib.name);
        println!("cargo:libcrypto_path={}", crypto_lib.path.display());
        println!("cargo:link_kind={kind}");
        let crypto_kind = crypto_link_kind(&crypto_lib.lib_type, is_fips_build());
        println!("cargo:rustc-link-lib={crypto_kind}={}", crypto_lib.name);
        if let Some(ssl_lib) = optional_ssl_lib.as_ref() {
            // `link_kind` (above) describes libcrypto. Without a requested lib
            // type the two libraries could in principle resolve to different
            // types; warn rather than export misleading metadata.
            if ssl_lib.lib_type != crypto_lib.lib_type {
                emit_warning(format!(
                    "libcrypto ({}) and libssl ({}) resolved to different library types; \
                     the exported link_kind describes libcrypto only",
                    crypto_lib.lib_type.description(),
                    ssl_lib.lib_type.description(),
                ));
            }
            println!("cargo:rustc-link-lib={kind}={}", ssl_lib.name);
            println!("cargo:libssl={}", ssl_lib.name);
            println!("cargo:libssl_path={}", ssl_lib.path.display());
            println!("cargo:rerun-if-changed={}", ssl_lib.path.display());
        }

        // After the libcrypto/libssl directives: GNU ld needs the providers to
        // follow the archive that references them.
        crate::emit_system_libs_metadata();

        println!("cargo:include={}", include_dir.display());
        println!("cargo:root={}", self.layout.marker_dir.display());

        println!("cargo:rerun-if-changed={}", include_dir.display());
        println!("cargo:rerun-if-changed={}", crypto_lib.path.display());
    }
}

fn crypto_link_kind(lib_type: &OutputLibType, fips_build: bool) -> &str {
    if fips_build && *lib_type == OutputLibType::Static {
        // rustc links the packed +whole-archive runtime check after the rlibs.
        // Ordinary bundling puts crypto in an earlier rlib, where a one-pass
        // linker can miss FIPS_mode when LTO removes the Rust references. Pack
        // crypto too, so it follows the check. Unlike -bundle, this also keeps
        // the native library in downstream Rust staticlib outputs.
        "static:+whole-archive"
    } else {
        lib_type.rust_lib_type()
    }
}

// =============================================================================
// Header validation / version extraction
// =============================================================================

// Minimum AWS-LC versions supported via the system-library path, for the
// non-FIPS `aws-lc-sys` crate. These are declared floors (not derived from the
// bundled submodule) whose support is proven by CI.
//
// To bump a floor, update three things together:
//   1. the constant below;
//   2. the `ref` of its leg in the `test-minimum-version` matrix in
//      `.github/workflows/system-lib-tests.yml` (CI verifies the pinned build
//      reports exactly the declared version);
//   3. its row in the table in `aws-lc-sys/README.md` (checked by
//      `test_readme_documents_minimum_versions`).
// The unit tests derive their boundary values from the constants and need no
// edits.

/// Floor with default features.
///
/// `4.2.0` is a release on the FIPS 4.x LTS branch (`fips-2025-09-12-lts`,
/// cut from mainline at v1.61.0), so installs built from that branch are
/// accepted alongside mainline (5.x). Mainline and LTS version lines never
/// overlap (see AWS-LC's `VERSIONING.md`), so a plain tuple comparison
/// suffices.
const MINIMUM_AWS_LC_VERSION: &str = "4.2.0";

/// Floor when the `unstable` feature is enabled; never lower than
/// `MINIMUM_AWS_LC_VERSION`.
///
/// Unstable aws-lc-rs APIs wrap functionality that lands on AWS-LC mainline
/// first and may be absent from the FIPS LTS branch, so this floor tracks
/// mainline (5.x). `5.6.0` is the first release with Keccak-256
/// (`EVP_keccak256`, aws/aws-lc#3245), which backs the unstable Keccak-256
/// digest (aws/aws-lc-rs#1266). The `5.7.0` floor also includes the
/// `EVP_DecryptUpdate` output-boundary fix (aws/aws-lc#3460). Bump it whenever
/// an unstable API or required fix depends on a newer mainline release.
const MINIMUM_AWS_LC_VERSION_UNSTABLE: &str = "5.7.0";

/// The library-version floor in effect for this build.
fn minimum_aws_lc_version() -> &'static str {
    if is_unstable() {
        MINIMUM_AWS_LC_VERSION_UNSTABLE
    } else {
        MINIMUM_AWS_LC_VERSION
    }
}

/// Minimum AWS-LC FIPS *module* version supported via the system-library path,
/// for `aws-lc-fips-sys`. The FIPS version (aws/aws-lc#3211) is decoupled from
/// the library version and increases monotonically across FIPS branches, so it
/// is a stable basis for comparison.
///
/// FIPS 4.x (`fips-2025-09-12-lts`) is the floor: aws-lc-rs unconditionally
/// references symbols (e.g. ML-DSA/PQDSA) that older FIPS modules do not
/// provide.
const MINIMUM_FIPS_VERSION: u32 = 4;

/// Finds the first `#define <name> ...` line in `base.h` content and returns
/// the value token following the macro name (or `""` for a bare `#define
/// <name>` with no value), or `None` if the macro is not `#define`d. Matching
/// on the leading whitespace-separated tokens — rather than a bare `contains`
/// — prevents a comment that merely mentions the macro name from
/// false-matching.
fn find_define<'a>(content: &'a str, name: &str) -> Option<&'a str> {
    // Last definition wins, mirroring preprocessor redefinition order
    // for the sequential (non-conditional) cases this parser handles.
    // A valueless `#define <name>` maps to "" so callers still
    // distinguish "defined" (`Some`) from "absent" (`None`).
    content.lines().fold(None, |found, line| {
        let mut tokens = line.split_whitespace();
        if tokens.next() == Some("#define") && tokens.next() == Some(name) {
            Some(tokens.next().unwrap_or(""))
        } else {
            found
        }
    })
}

/// Whether a `#define` value disables the macro (e.g. a crafted
/// `#define OPENSSL_IS_AWSLC 0` must not count as the AWS-LC marker).
fn define_value_is_zero(value: &str) -> bool {
    matches!(value.trim(), "0" | "(0)" | "false" | "FALSE")
}

/// Reads `<include_dir>/openssl/base.h`, verifies the `OPENSSL_IS_AWSLC` marker
/// (rejecting `OpenSSL`/`BoringSSL`), and returns the header path and contents.
fn read_and_validate_base_h(include_dir: &Path) -> Result<(PathBuf, String), String> {
    let base_h = include_dir.join("openssl").join("base.h");
    let content = std::fs::read_to_string(&base_h)
        .map_err(|e| format!("Failed to read {}: {}", base_h.display(), e))?;

    let has_awslc_marker =
        find_define(&content, "OPENSSL_IS_AWSLC").is_some_and(|value| !define_value_is_zero(value));
    if !has_awslc_marker {
        return Err(format!(
            "Headers at {} are not valid AWS-LC headers.\n\
             The OPENSSL_IS_AWSLC marker was not found in base.h.\n\
             Ensure the path contains AWS-LC headers, not OpenSSL or BoringSSL.",
            include_dir.display()
        ));
    }

    Ok((base_h, content))
}

/// Validates the headers are AWS-LC and returns the library version string
/// (`AWSLC_VERSION_NUMBER_STRING`).
fn validate_and_extract_version(include_dir: &Path) -> Result<String, String> {
    let (base_h, content) = read_and_validate_base_h(include_dir)?;
    extract_version(&base_h, &content)
}

/// Validates the headers are AWS-LC and returns the FIPS module version.
fn validate_and_resolve_fips_version(include_dir: &Path) -> Result<u32, String> {
    let (base_h, content) = read_and_validate_base_h(include_dir)?;
    resolve_fips_version(&base_h, &content)
}

/// Resolves the FIPS module version from `base.h` and generates the constant
/// consumed by `aws-lc-fips-sys::fips_version()`. Used by the source-build
/// path; the system-library path reuses the version resolved by `validate`.
pub(crate) fn emit_fips_version(include_dir: &Path) -> Result<(), String> {
    let (base_h, content) = read_and_validate_base_h(include_dir)?;
    let fips_version = resolve_fips_version(&base_h, &content)?;
    write_fips_version(fips_version)
}

/// Writes `OUT_DIR/fips_version.rs`: a bare `u32` literal that `include!`
/// expands in const context, keeping `fips_version()` a `const fn`.
pub(crate) fn write_fips_version(fips_version: u32) -> Result<(), String> {
    let dest = out_dir().join("fips_version.rs");
    std::fs::write(&dest, format!("{fips_version}\n"))
        .map_err(|e| format!("Failed to write {}: {e}", dest.display()))
}

/// Extracts `AWSLC_VERSION_NUMBER_STRING` from already-loaded `base.h`
/// content. Kept separate from `validate_and_extract_version` so the
/// bundled-version guard test can call it directly, skipping the
/// `OPENSSL_IS_AWSLC` marker check (the bundled headers are AWS-LC by
/// construction).
fn extract_version(base_h: &Path, content: &str) -> Result<String, String> {
    let Some(value) = find_define(content, "AWSLC_VERSION_NUMBER_STRING") else {
        return Err(format!(
            "Could not find AWSLC_VERSION_NUMBER_STRING in {}.",
            base_h.display()
        ));
    };
    let trimmed = value.trim_matches('"');
    if trimmed != value && !trimmed.is_empty() {
        Ok(trimmed.to_string())
    } else {
        Err(format!(
            "Malformed AWSLC_VERSION_NUMBER_STRING in {}",
            base_h.display()
        ))
    }
}

fn version_at_least(installed: &str, required: &str) -> Result<bool, String> {
    let parse = |s: &str| -> Result<(u32, u32, u32), String> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 3 {
            return Err(format!("Invalid version format: {s}"));
        }
        Ok((
            parts[0]
                .parse()
                .map_err(|_| format!("Invalid major: {}", parts[0]))?,
            parts[1]
                .parse()
                .map_err(|_| format!("Invalid minor: {}", parts[1]))?,
            parts[2]
                .parse()
                .map_err(|_| format!("Invalid patch: {}", parts[2]))?,
        ))
    };
    Ok(parse(installed)? >= parse(required)?)
}

/// Resolves the FIPS module version from `base.h`: prefers the
/// `AWSLC_FIPS_VERSION_NUMBER` macro (FIPS 4.x+ / mainline, aws/aws-lc#3211),
/// falling back to the major of `AWSLC_VERSION_NUMBER_STRING` on legacy FIPS
/// branches (<= 3.x) that predate the macro.
fn resolve_fips_version(base_h: &Path, content: &str) -> Result<u32, String> {
    if let Some(version) = extract_fips_version_number(content)? {
        return Ok(version);
    }
    let version = extract_version(base_h, content)?;
    version_major(&version)
}

/// Extracts the integer `AWSLC_FIPS_VERSION_NUMBER` macro.
///
/// Returns `Ok(None)` when the macro is absent (a legacy FIPS branch that
/// predates it; callers fall back to the version-string major). A macro that is
/// *present but unparseable* is a hard error rather than a silent fallback:
/// post-decoupling (aws/aws-lc#3211) the library version is not a reliable
/// substitute, so masking a malformed authoritative value would be wrong.
fn extract_fips_version_number(content: &str) -> Result<Option<u32>, String> {
    let Some(value) = find_define(content, "AWSLC_FIPS_VERSION_NUMBER") else {
        return Ok(None);
    };
    value.parse::<u32>().map(Some).map_err(|_| {
        let shown = if value.is_empty() { "<empty>" } else { value };
        format!("Malformed AWSLC_FIPS_VERSION_NUMBER: expected an unsigned integer, found {shown}")
    })
}

/// Parses the MAJOR component of a `MAJOR.MINOR.PATCH` version string.
fn version_major(version: &str) -> Result<u32, String> {
    version
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
        .ok_or_else(|| format!("Invalid version format: {version}"))
}

// =============================================================================
// Library resolution
// =============================================================================

/// Candidate bare library names for libcrypto, in preference order.
///
/// `crypto` covers plain AWS-LC installs (the common case). `crypto-awslc`
/// covers installs produced with `ENABLE_DIST_PKG=ON` or a non-Apple Unix
/// shared build that disables `ENABLE_PRE_SONAME_BUILD`, where AWS-LC's
/// `CMake` appends the `-awslc` SONAME suffix to the library file name.
///
/// Note: the `BORINGSSL_PREFIX` symbol-prefixing feature does *not* rename
/// the library file in upstream AWS-LC's build — it only renames the
/// symbols inside. Do not try to apply the symbol prefix here.
const CRYPTO_LIB_CANDIDATES: &[&str] = &["crypto", "crypto-awslc"];

/// Candidate bare library names for libssl, in preference order.
/// See `CRYPTO_LIB_CANDIDATES` for the rationale.
const SSL_LIB_CANDIDATES: &[&str] = &["ssl", "ssl-awslc"];

/// Candidate libcrypto names when the headers use the cohabiting
/// `include/aws-lc` layout. AWS-LC installs that layout only together with the
/// `-awslc` suffix, whose purpose is to share a prefix with OpenSSL, so an
/// unsuffixed `crypto` there belongs to OpenSSL and must never be linked.
/// Reordering is not enough: `resolve_library` tries every name in the
/// preferred linkage first, so a static OpenSSL `libcrypto.a` would still beat
/// a shared-only `libcrypto-awslc`.
const COHABITING_CRYPTO_LIB_CANDIDATES: &[&str] = &["crypto-awslc"];

/// Candidate libssl names for the cohabiting layout.
/// See `COHABITING_CRYPTO_LIB_CANDIDATES` for the rationale.
const COHABITING_SSL_LIB_CANDIDATES: &[&str] = &["ssl-awslc"];

/// Resolves a library, choosing the linkage form based on `requested_lib_type`.
///
/// `lib_kind` is the human-readable name used in error messages
/// (e.g. `"crypto"` or `"ssl"`).
///
/// When `requested_lib_type` is `Some`, the user has set `AWS_LC_SYS_STATIC`
/// explicitly and the requested form is required: if only the other form
/// is present we return an error rather than silently falling back. When
/// `requested_lib_type` is `None`, we prefer the form picked by
/// `OutputLibType::default()` but fall back to whichever form is available.
fn resolve_library(
    lib_dir: &Path,
    requested_lib_type: Option<OutputLibType>,
    lib_kind: &str,
    candidate_names: &[&str],
) -> Result<ResolvedLib, String> {
    let preferred = requested_lib_type.unwrap_or_default();

    if let Some(found) = find_candidate(lib_dir, preferred, candidate_names) {
        return Ok(found);
    }

    // Preferred form not present. Probe the opposite form so we can give
    // an accurate diagnostic: "wrong form on disk" vs "nothing on disk".
    let opposite = preferred.opposite();
    let opposite_match = find_candidate(lib_dir, opposite, candidate_names);

    if requested_lib_type.is_some() {
        // User explicitly requested a form that isn't available; do not
        // silently fall back.
        if opposite_match.is_some() {
            return Err(format!(
                "{var} is set to request {requested} linking, but only a {got} {lib_kind} library was found in {}.\n\
                 Expected one of: {}\n\
                 Provide the requested form at this location, or unset {var} to allow \
                 the available form.",
                lib_dir.display(),
                expected_lib_filenames(candidate_names, Some(preferred)),
                requested = preferred.description(),
                got = opposite.description(),
                var = crate_env_var_name("STATIC"),
            ));
        }
        return Err(format!(
            "{var} is set to request {requested} linking, but no {lib_kind} library was found in {}.\n\
             Expected one of: {}",
            lib_dir.display(),
            expected_lib_filenames(candidate_names, Some(preferred)),
            requested = preferred.description(),
            var = crate_env_var_name("STATIC"),
        ));
    }

    if let Some(found) = opposite_match {
        let desc = opposite.description();
        emit_warning(format!(
            "Only {desc} {lib_kind} library found in system install; using {desc} linking."
        ));
        return Ok(found);
    }

    Err(format!(
        "No {lib_kind} library found in {}\n\
         Expected one of: {}",
        lib_dir.display(),
        expected_lib_filenames(candidate_names, None),
    ))
}

/// Returns the first candidate in `candidates` whose library of the given
/// `lib_type` exists in `lib_dir`.
fn find_candidate(
    lib_dir: &Path,
    lib_type: OutputLibType,
    candidates: &[&str],
) -> Option<ResolvedLib> {
    candidates.iter().find_map(|name| {
        probe_lib(lib_dir, name, lib_type).map(|path| ResolvedLib {
            lib_type,
            name: (*name).to_string(),
            path,
        })
    })
}

/// Returns `true` when the target is Windows with the MSVC toolchain.
fn is_msvc() -> bool {
    matches!(
        (target_os().as_str(), target_env().as_str()),
        ("windows", "msvc")
    )
}

/// Probes for a library named `name` of the requested `lib_type` in `lib_dir`.
///
/// On MSVC, both static archives and DLL import libraries are named
/// `{name}.lib`. The two are disambiguated by `msvc_has_sibling_dll`: if
/// `../bin/{name}.dll` exists, the `.lib` is an import library (dynamic);
/// otherwise it is a real static archive.
///
/// On MinGW, the runtime DLL is installed to `bin/` rather than `lib_dir`, so
/// the import library `lib{name}.dll.a` is the only artifact to look for here.
fn probe_lib(lib_dir: &Path, name: &str, lib_type: OutputLibType) -> Option<PathBuf> {
    let want_dynamic = matches!(lib_type, OutputLibType::Dynamic);
    let path = lib_dir.join(lib_type.library_filename(name));
    if !path.exists() {
        return None;
    }
    // MSVC: `{name}.lib` could be either a real static archive or a DLL
    // import library. Classify by sibling-DLL presence.
    if is_msvc() && msvc_has_sibling_dll(lib_dir, name) != want_dynamic {
        return None;
    }
    Some(path)
}

/// Comma-separated list of platform-appropriate filenames the resolver looks
/// for. Used purely for error messages. On MSVC `library_filename` returns the
/// same `{base}.lib` for either linkage, so `filter` doesn't change the
/// resulting list there (deduplicated below).
fn expected_lib_filenames(candidates: &[&str], filter: Option<OutputLibType>) -> String {
    let lib_types: &[OutputLibType] = match filter {
        Some(OutputLibType::Static) => &[OutputLibType::Static],
        Some(OutputLibType::Dynamic) => &[OutputLibType::Dynamic],
        None => &[OutputLibType::Static, OutputLibType::Dynamic],
    };
    let mut names: Vec<String> = Vec::new();
    for &lt in lib_types {
        for base in candidates {
            let name = lt.library_filename(base);
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names.join(", ")
}

/// Returns `true` when a sibling `../bin/{name}.dll` exists relative to
/// `lib_dir`. `CMake` installs the runtime DLL under `bin/` while the import
/// library goes to `lib/` on MSVC, so this is the canonical way to detect
/// that the `.lib` in `lib_dir` is an import library rather than a real
/// static archive.
fn msvc_has_sibling_dll(lib_dir: &Path, name: &str) -> bool {
    lib_dir
        .parent()
        .is_some_and(|root| root.join("bin").join(format!("{name}.dll")).exists())
}

// =============================================================================
// Bindings resolution
// =============================================================================

/// Core symbols every AWS-LC bindings file must declare; used to spot-check
/// that a bindings file and the library being linked belong together.
const REQUIRED_BINDING_SYMBOLS: &[&str] = &["CRYPTO_library_init", "EVP_PKEY_new", "SHA256"];

/// Extracts the `link_name` declared for `fn_name` in generated bindings
/// text (searching backwards from the declaration), falling back to the
/// plain Rust name when no explicit `link_name` is present.
fn bindings_link_name(content: &str, fn_name: &str) -> Option<String> {
    let needle = format!("pub fn {fn_name}(");
    let pos = content.find(&needle)?;
    // Bound the window at the previous function declaration so a
    // preceding function's `link_name` is never attributed to this one.
    let mut window_start = content[..pos].rfind("pub fn ").map(|p| p + 1).unwrap_or(0);
    window_start = window_start.max(pos.saturating_sub(512));
    while window_start < pos && !content.is_char_boundary(window_start) {
        window_start += 1;
    }
    let window = &content[window_start..pos];
    let link_marker = "link_name = \"";
    window
        .rfind(link_marker)
        .map(|start| {
            let rest = &window[start + link_marker.len()..];
            rest.split('"').next().unwrap_or(fn_name).to_string()
        })
        .or_else(|| Some(fn_name.to_string()))
}

/// Extracts a `X.Y.Z` version literal following `AWSLC_VERSION_NUMBER_STRING`
/// in generated bindings text, if present.
fn bindings_version_string(content: &str) -> Option<String> {
    let pos = content.find("AWSLC_VERSION_NUMBER_STRING")?;
    let window = &content[pos..content.len().min(pos + 512)];
    let start = window.find('"')? + 1;
    let rest = &window[start..];
    let end = rest.find('"')?;
    let candidate = rest[..end]
        .trim_end_matches('\0')
        .strip_suffix("\\0")
        .unwrap_or(rest[..end].trim_end_matches('\0'));
    let parts: Vec<&str> = candidate.split('.').collect();
    if parts.len() == 3 && parts.iter().all(|p| p.parse::<u32>().is_ok()) {
        Some(candidate.to_string())
    } else {
        None
    }
}

/// Normalizes a symbol name for comparison: strips any `@version`
/// suffix and a single leading underscore (Mach-O symbol prefixing).
fn normalize_symbol(name: &str) -> &str {
    name.split('@')
        .next()
        .unwrap_or(name)
        .strip_prefix('_')
        .unwrap_or(name.split('@').next().unwrap_or(name))
}

/// Parses *defined* symbols from `nm` output. Undefined symbols (`U`)
/// are not exports and must not satisfy the consistency check. Handles
/// both `addr TYPE name` (3-field) and `TYPE name` (2-field, e.g.
/// dynamic listings without addresses) line shapes.
fn defined_symbols_nm(output: &str) -> Vec<String> {
    let mut defined = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (ty, name) = match fields.as_slice() {
            [_, ty, name, ..] if ty.len() == 1 => (*ty, *name),
            [ty, name, ..] if ty.len() == 1 => (*ty, *name),
            _ => continue,
        };
        // nm type letters: uppercase = global/defined, lowercase =
        // local symbols (also defined), `U`/`u` = undefined.
        if ty != "U" && ty != "u" && ty.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
            defined.push(normalize_symbol(name).to_string());
        }
    }
    defined
}

/// Parses *defined* symbols from `objdump -T` output (lines whose
/// section/flag fields include `DF`/`DO`, symbol is the last field).
fn defined_symbols_objdump(output: &str) -> Vec<String> {
    let mut defined = Vec::new();
    for line in output.lines() {
        if line.contains(" DF ") || line.contains(" DO ") {
            if let Some(last) = line.split_whitespace().last() {
                defined.push(normalize_symbol(last).to_string());
            }
        }
    }
    defined
}

/// Runs the first available symbol-dump tool against `lib_path` and
/// returns its *defined* symbols, uncapped (never via the truncating
/// `execute_command` helper: a 32 KiB prefix would hide symbols).
/// `None` means no tool could run successfully at all.
#[cfg(unix)]
fn library_defined_symbols(lib_path: &Path) -> Option<Vec<String>> {
    let attempts: &[(&str, &[&str])] = &[
        ("nm", &["-D", "--defined-only"]),
        ("nm", &[]),
        ("llvm-nm", &["-D", "--defined-only"]),
        ("llvm-nm", &[]),
        ("objdump", &["-T"]),
    ];
    for (tool, flags) in attempts {
        let Ok(output) = std::process::Command::new(tool)
            .args(*flags)
            .arg(lib_path)
            .output()
        else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        return Some(if tool.contains("objdump") {
            defined_symbols_objdump(&text)
        } else {
            defined_symbols_nm(&text)
        });
    }
    None
}

/// Cross-checks a resolved bindings file against the library it will be
/// linked with: required symbols declared in the bindings must be
/// *defined* exports of the library, and a version string embedded in
/// the bindings must match the headers.
///
/// Fails closed: when the bindings declare required symbols (real
/// bindings always do) but no symbol tool can dump the library, or the
/// dump yields no defined symbols, verification errors rather than
/// passing unverified. Bindings declaring none of the required symbols
/// warn and pass (placeholder bindings in tests). The version check is
/// skipped only under the explicit `SYSTEM_SKIP_VERSION_CHECK` opt-out.
fn verify_bindings_match_library(
    bindings_path: &Path,
    lib_path: &Path,
    include_dir: &Path,
    skip_version_check: bool,
) -> Result<(), String> {
    let content = std::fs::read_to_string(bindings_path).map_err(|e| {
        format!(
            "Failed to read bindings file {} for consistency check: {e}",
            bindings_path.display()
        )
    })?;

    // Version embedded in the bindings, when present, must match the
    // headers. Extraction failure fails closed (unless the version
    // check was explicitly skipped by the user).
    if !skip_version_check {
        if let Some(bindings_version) = bindings_version_string(&content) {
            let header_version = validate_and_extract_version(include_dir)?;
            if bindings_version != header_version {
                return Err(format!(
                    "Bindings file {} declares AWS-LC version {bindings_version} but the \
                     headers at {} declare {header_version}; the bindings and library \
                     installs do not belong together. Regenerate/install matching bindings, \
                     or set {} to point at the correct bindings file.",
                    bindings_path.display(),
                    include_dir.display(),
                    crate_env_var_name("SYSTEM_BINDINGS"),
                ));
            }
        }
    }

    let required: Vec<(String, String)> = REQUIRED_BINDING_SYMBOLS
        .iter()
        .filter_map(|name| {
            bindings_link_name(&content, name).map(|link| ((*name).to_string(), link))
        })
        .collect();
    if required.is_empty() {
        emit_warning(format!(
            "Could not verify bindings file {} against {} \
             (none of the required symbols {} are declared); skipping the consistency check.",
            bindings_path.display(),
            lib_path.display(),
            REQUIRED_BINDING_SYMBOLS.join(", ")
        ));
        return Ok(());
    }

    #[cfg(unix)]
    {
        match library_defined_symbols(lib_path) {
            None => {
                return Err(format!(
                    "Could not verify bindings file {} against {}: no symbol-dump tool \
                     (nm, llvm-nm, or objdump) could run successfully. Install binutils \
                     (or llvm) so the bindings/library consistency check can run; \
                     refusing to link unverified bindings.",
                    bindings_path.display(),
                    lib_path.display()
                ));
            }
            Some(defined) if defined.is_empty() => {
                return Err(format!(
                    "Bindings file {} declares required symbols ({}) but {} exports no \
                     defined symbols; it is not a usable libcrypto or does not belong \
                     with these bindings.",
                    bindings_path.display(),
                    REQUIRED_BINDING_SYMBOLS.join(", "),
                    lib_path.display()
                ));
            }
            Some(defined) => {
                for (rust_name, link_name) in &required {
                    if !defined.iter().any(|s| s == &normalize_symbol(link_name)) {
                        return Err(format!(
                            "Bindings file {} link_name for {rust_name} ({link_name}) is not \
                             a defined export of {}; the bindings and library do not \
                             belong together.",
                            bindings_path.display(),
                            lib_path.display()
                        ));
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        emit_warning(format!(
            "Bindings/library symbol consistency check is not available on this \
             platform; skipping it for {} against {}.",
            bindings_path.display(),
            lib_path.display()
        ));
    }
    Ok(())
}

/// Locates pre-generated bindings, either from the explicit override or the
/// conventional install location populated by AWS-LC's `CMake` install (see
/// <https://github.com/aws/aws-lc/pull/2999>, AWS-LC v1.68.0+).
///
/// `bindings_prefix` is the install prefix under which `share/rust/` is
/// searched; it is `None` for discovery sources that couldn't determine a
/// prefix (in which case only an explicit override can supply bindings).
///
/// A misconfigured override is a hard error rather than a silent fall-through,
/// since the user clearly asked for those specific bindings.
fn resolve_bindings(
    bindings_prefix: Option<&Path>,
    bindings_override: &Option<PathBuf>,
) -> Result<PathBuf, String> {
    if let Some(path) = bindings_override {
        if path.is_file() {
            return Ok(path.clone());
        }
        return Err(format!(
            "{} does not point to a file: {}",
            crate_env_var_name("SYSTEM_BINDINGS"),
            path.display()
        ));
    }

    let Some(prefix) = bindings_prefix else {
        return Err(format!(
            "No pre-generated bindings found for system-installed AWS-LC.\n\
             The detected install did not expose an install prefix from which to\n\
             locate share/rust/aws_lc_bindings.rs. Set {} to point at a bindings file.",
            crate_env_var_name("SYSTEM_BINDINGS"),
        ));
    };

    let conventional = prefix.join("share").join("rust").join("aws_lc_bindings.rs");
    if conventional.is_file() {
        return Ok(conventional);
    }

    Err(format!(
        "No pre-generated bindings found for system-installed AWS-LC.\n\n\
         To resolve this, either:\n\
         1. Install AWS-LC with Rust bindings (share/rust/aws_lc_bindings.rs) under {}, or\n\
         2. Set {} to point to a bindings file",
        prefix.display(),
        crate_env_var_name("SYSTEM_BINDINGS"),
    ))
}

#[cfg(test)]
mod bindings_consistency_tests {
    use super::*;

    #[test]
    fn extracts_link_name_and_version_from_bindings_text() {
        let content = r#"pub const AWSLC_VERSION_NUMBER_STRING: &[u8; 8] = b"5.16.0\0";
extern "C" {
    #[link_name = "aws_lc_0_48_0_CRYPTO_library_init"]
    pub fn CRYPTO_library_init() -> i32;
    pub fn EVP_PKEY_new() -> *mut u8;
}"#;
        assert_eq!(
            bindings_link_name(content, "CRYPTO_library_init").as_deref(),
            Some("aws_lc_0_48_0_CRYPTO_library_init")
        );
        assert_eq!(
            bindings_link_name(content, "EVP_PKEY_new").as_deref(),
            Some("EVP_PKEY_new")
        );
        assert_eq!(bindings_link_name(content, "SHA256"), None);
        assert_eq!(bindings_version_string(content).as_deref(), Some("5.16.0"));
        assert_eq!(bindings_version_string("// bindings"), None);
    }

    #[test]
    fn defined_symbols_parsing_handles_versions_undefined_and_underscore() {
        // Defined (`T`) symbols count (version suffix stripped);
        // undefined (`U`) symbols must not satisfy the check.
        let output = "0000 T aws_lc_0_48_0_SHA256@@Base\n                 U aws_lc_missing\n                 U printf\n";
        let defined = defined_symbols_nm(output);
        assert!(defined.iter().any(|s| s == "aws_lc_0_48_0_SHA256"));
        assert!(!defined.iter().any(|s| s == "aws_lc_missing"));
        assert!(!defined.iter().any(|s| s == "printf"));
        // Mach-O leading underscore is normalized away.
        let mac = defined_symbols_nm("0000 T _CRYPTO_library_init\n");
        assert!(mac.iter().any(|s| s == "CRYPTO_library_init"));
        // objdump -T defined lines.
        let objdump = "0000000000000000      DF .text 0000000000000000 Base aws_lc_0_48_0_SHA256@@Base\n0000000000000000      DO .rodata 0000000000000000 Base aws_lc_table\n";
        let defined = defined_symbols_objdump(objdump);
        assert!(defined.iter().any(|s| s == "aws_lc_0_48_0_SHA256"));
        assert!(defined.iter().any(|s| s == "aws_lc_table"));
    }
}

#[cfg(test)]
#[path = "system_library_tests.rs"]
mod tests;
