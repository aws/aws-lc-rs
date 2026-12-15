// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

// NOTE: This module is intended to produce an equivalent "libcrypto" static library to the one
// produced by the CMake. Changes to CMake relating to compiler checks and/or special build flags
// may require modifications to the logic in this module.

mod apple_aarch64;
mod apple_x86_64;
mod linux_aarch64;
mod linux_arm;
mod linux_ppc64le;
mod linux_x86;
mod linux_x86_64;
mod universal;
mod win_aarch64;
mod win_x86;
mod win_x86_64;

use crate::nasm_builder::NasmBuilder;
use crate::{
    cargo_env, compiler_is_cl_like, crate_env_var_name, emit_warning, env_crate_var_to_bool,
    env_var_to_bool, execute_command, export_crate_overrides, find_clang_cl, is_cross_compiling,
    is_link_whole_archive, is_no_asm, is_small, out_dir, requested_c_std, set_env_for_target,
    should_build_jitter_entropy, target, target_arch, target_env, target_is_msvc, target_os,
    target_vendor, use_prebuilt_nasm, CStdRequested, EnvGuard, OutputLibType,
};
use std::cell::Cell;
use std::collections::HashMap;
use std::env;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[non_exhaustive]
#[derive(PartialEq, Eq)]
pub(crate) enum CompilerFeature {
    NeonSha3,
}

pub(crate) struct CcBuilder {
    manifest_dir: PathBuf,
    out_dir: PathBuf,
    build_prefix: Option<String>,
    output_lib_type: OutputLibType,
    compiler_features: Cell<Vec<CompilerFeature>>,
    /// Never used itself; see [`CcBuilder::new_build`].
    build_template: cc::Build,
}

use std::fs;

fn identify_sources() -> Vec<&'static str> {
    let mut source_files: Vec<&'static str> = vec![];
    source_files.append(&mut Vec::from(universal::CRYPTO_LIBRARY));
    let mut target_specific_source_found = true;
    if target_os() == "windows" {
        if target_arch() == "x86_64" {
            source_files.append(&mut Vec::from(win_x86_64::CRYPTO_LIBRARY));
        } else if target_arch() == "aarch64" {
            source_files.append(&mut Vec::from(win_aarch64::CRYPTO_LIBRARY));
        } else if target_arch() == "x86" {
            source_files.append(&mut Vec::from(win_x86::CRYPTO_LIBRARY));
        } else {
            target_specific_source_found = false;
        }
    } else if target_vendor() == "apple" {
        if target_arch() == "x86_64" {
            source_files.append(&mut Vec::from(apple_x86_64::CRYPTO_LIBRARY));
        } else if target_arch() == "aarch64" {
            source_files.append(&mut Vec::from(apple_aarch64::CRYPTO_LIBRARY));
        } else {
            target_specific_source_found = false;
        }
    } else if target_arch() == "x86_64" {
        source_files.append(&mut Vec::from(linux_x86_64::CRYPTO_LIBRARY));
    } else if target_arch() == "aarch64" {
        source_files.append(&mut Vec::from(linux_aarch64::CRYPTO_LIBRARY));
    } else if target_arch() == "arm" {
        source_files.append(&mut Vec::from(linux_arm::CRYPTO_LIBRARY));
    } else if target_arch() == "x86" {
        source_files.append(&mut Vec::from(linux_x86::CRYPTO_LIBRARY));
    } else if target_arch() == "powerpc64" {
        source_files.append(&mut Vec::from(linux_ppc64le::CRYPTO_LIBRARY));
    } else {
        target_specific_source_found = false;
    }
    if !target_specific_source_found {
        emit_warning(format!(
            "No target-specific source found: {}-{}",
            target_os(),
            target_arch()
        ));
    }

    source_files
}

/// Whether optimized `cc` builds should define `NDEBUG`, mirroring CMake's
/// Release and RelWithDebInfo profiles. Cargo's dev profile uses
/// `OPT_LEVEL=0`, which keeps assertions enabled like a CMake Debug build.
fn should_define_ndebug(opt_level: &str) -> bool {
    opt_level != "0"
}

/// Newest modification time of any file under `roots` (recursively).
/// Unreadable entries are skipped rather than failing the check.
/// Directory-symlink cycles are detected via the canonical ancestor
/// chain and pruned instead of looping forever.
fn newest_mtime_under(roots: &[PathBuf]) -> Option<SystemTime> {
    fn walk(path: &Path, ancestors: &mut Vec<PathBuf>, newest: &mut Option<SystemTime>) {
        let Ok(metadata) = std::fs::metadata(path) else {
            return;
        };
        if metadata.is_dir() {
            let Ok(canonical) = path.canonicalize() else {
                return;
            };
            if ancestors.contains(&canonical) {
                return;
            }
            ancestors.push(canonical);
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    walk(&entry.path(), ancestors, newest);
                }
            }
            ancestors.pop();
        } else if let Ok(mtime) = metadata.modified() {
            *newest = Some(newest.map_or(mtime, |current: SystemTime| current.max(mtime)));
        }
    }
    let mut newest = None;
    let mut ancestors = Vec::new();
    for root in roots {
        walk(root, &mut ancestors, &mut newest);
    }
    newest
}

/// Content fingerprint of every file under `roots`: a hash over sorted
/// relative paths and file contents. Unlike mtimes, this detects
/// changes applied with preserved timestamps (`cp -p`, tar extraction,
/// `touch -r`). Returns `None` on any unreadable entry or
/// directory-symlink cycle (callers must treat that as "not fresh"
/// and recompile, never as fresh).
fn input_fingerprint_under(roots: &[PathBuf]) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    fn hash_file(
        hasher: &mut std::collections::hash_map::DefaultHasher,
        path: &Path,
    ) -> Option<()> {
        use std::hash::Hasher as _;
        let bytes = std::fs::read(path).ok()?;
        path.to_string_lossy().hash(hasher);
        bytes.len().hash(hasher);
        hasher.write(&bytes);
        Some(())
    }
    fn walk(
        path: &Path,
        hasher: &mut std::collections::hash_map::DefaultHasher,
        ancestors: &mut Vec<PathBuf>,
    ) -> Option<()> {
        let metadata = std::fs::metadata(path).ok()?;
        if metadata.is_dir() {
            let canonical = path.canonicalize().ok()?;
            if ancestors.contains(&canonical) {
                return None;
            }
            ancestors.push(canonical);
            let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
                .ok()?
                .collect::<Result<Vec<_>, _>>()
                .ok()?
                .into_iter()
                .map(|e| e.path())
                .collect();
            entries.sort();
            for entry in &entries {
                walk(entry, hasher, ancestors)?;
            }
            ancestors.pop();
            Some(())
        } else {
            hash_file(hasher, path)
        }
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let mut ancestors = Vec::new();
    for root in roots {
        walk(root, &mut hasher, &mut ancestors)?;
    }
    Some(hasher.finish())
}

/// Hashes a single file's contents (for binding the reuse stamp to the
/// exact archive bytes it recorded). `None` if unreadable.
fn hash_file_contents(path: &Path) -> Option<u64> {
    use std::hash::Hasher as _;
    let bytes = std::fs::read(path).ok()?;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.len().hash(&mut hasher);
    hasher.write(&bytes);
    Some(hasher.finish())
}

#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BuildOption {
    STD(String),
    FLAG(String),
    DEFINE(String, String),
    INCLUDE(PathBuf),
}
impl BuildOption {
    fn std<T: ToString + ?Sized>(val: &T) -> Self {
        Self::STD(val.to_string())
    }
    fn flag<T: ToString + ?Sized>(val: &T) -> Self {
        Self::FLAG(val.to_string())
    }
    fn flag_if_supported<T: ToString + ?Sized>(cc_build: &cc::Build, flag: &T) -> Option<Self> {
        // `Ok(false)` means the compiler rejected the flag (feature
        // absent); `Err` means the probe itself could not run. Keep the
        // fallback for both, but make probe failures visible instead of
        // indistinguishable from "unsupported".
        match cc_build.is_flag_supported(flag.to_string()) {
            Ok(true) => Some(Self::FLAG(flag.to_string())),
            Ok(false) => None,
            Err(e) => {
                emit_warning(format!(
                    "Compiler flag probe for '{}' could not run ({e}); \
                     treating the flag as unsupported.",
                    flag.to_string()
                ));
                None
            }
        }
    }

    fn define<K: ToString + ?Sized, V: ToString + ?Sized>(key: &K, val: &V) -> Self {
        Self::DEFINE(key.to_string(), val.to_string())
    }

    fn include<P: Into<PathBuf>>(path: P) -> Self {
        Self::INCLUDE(path.into())
    }

    fn apply_cc<'a>(&self, cc_build: &'a mut cc::Build) -> &'a mut cc::Build {
        match self {
            BuildOption::STD(val) => cc_build.std(val),
            BuildOption::FLAG(val) => cc_build.flag(val),
            BuildOption::DEFINE(key, val) => cc_build.define(key, Some(val.as_str())),
            BuildOption::INCLUDE(path) => cc_build.include(path.as_path()),
        }
    }

    pub(crate) fn apply_cmake<'a>(
        &self,
        cmake_cfg: &'a mut cmake::Config,
        is_cl_like: bool,
    ) -> &'a mut cmake::Config {
        if is_cl_like {
            match self {
                BuildOption::STD(val) => cmake_cfg.define(
                    "CMAKE_C_STANDARD",
                    val.to_ascii_lowercase().strip_prefix('c').unwrap_or("11"),
                ),
                BuildOption::FLAG(val) => cmake_cfg.cflag(val),
                BuildOption::DEFINE(key, val) => cmake_cfg.cflag(format!("/D{key}={val}")),
                BuildOption::INCLUDE(path) => cmake_cfg.cflag(format!("/I{}", path.display())),
            }
        } else {
            match self {
                BuildOption::STD(val) => cmake_cfg.define(
                    "CMAKE_C_STANDARD",
                    val.to_ascii_lowercase().strip_prefix('c').unwrap_or("11"),
                ),
                BuildOption::FLAG(val) => cmake_cfg.cflag(val),
                BuildOption::DEFINE(key, val) => cmake_cfg.cflag(format!("-D{key}={val}")),
                BuildOption::INCLUDE(path) => cmake_cfg.cflag(format!("-I{}", path.display())),
            }
        }
    }

    pub(crate) fn apply_nasm<'a>(&self, nasm_builder: &'a mut NasmBuilder) -> &'a mut NasmBuilder {
        match self {
            BuildOption::FLAG(val) => nasm_builder.flag(val),
            BuildOption::DEFINE(key, val) => nasm_builder.define(key, Some(val.as_str())),
            BuildOption::INCLUDE(path) => nasm_builder.include(path.as_path()),
            BuildOption::STD(_) => nasm_builder, // STD ignored for NASM
        }
    }
}

impl CcBuilder {
    fn small_c_build_options() -> Vec<BuildOption> {
        vec![BuildOption::define("OPENSSL_SMALL", "1")]
    }

    fn small_nasm_build_options() -> Vec<BuildOption> {
        // Raw NASM sources cannot include target.h, where OPENSSL_SMALL implies this gate.
        vec![
            BuildOption::define("OPENSSL_SMALL", "1"),
            BuildOption::define("MY_ASSEMBLER_IS_TOO_OLD_FOR_512AVX", "1"),
        ]
    }

    pub(crate) fn new(
        manifest_dir: PathBuf,
        out_dir: PathBuf,
        build_prefix: Option<String>,
        output_lib_type: OutputLibType,
    ) -> Self {
        Self {
            manifest_dir,
            out_dir,
            build_prefix,
            output_lib_type,
            compiler_features: Cell::new(vec![]),
            build_template: cc::Build::new(),
        }
    }

    /// A new `cc::Build` for compiling the library or probing the compiler.
    ///
    /// Clones share the template's caches, so cc identifies the compiler once for
    /// all of them. With cc < 1.2.57 clones also share env reads: call this only
    /// after compiler selection and any crate CFLAGS override are in place. Do not
    /// use it for builds with different flags (jitterentropy, the memcmp probe),
    /// or use the template directly: on cc 1.6+ that would snapshot the environment
    /// for every later clone.
    fn new_build(&self) -> cc::Build {
        self.build_template.clone()
    }

    pub(crate) fn collect_universal_build_options(
        &self,
        cc_build: &cc::Build,
        do_quote_paths: bool,
    ) -> (bool, Vec<BuildOption>) {
        let mut build_options: Vec<BuildOption> = Vec::new();

        let is_cl_like = compiler_is_cl_like(&cc_build.get_compiler());

        match requested_c_std() {
            CStdRequested::C99 => {
                build_options.push(BuildOption::std("c99"));
            }
            CStdRequested::C11 => {
                build_options.push(BuildOption::std("c11"));
            }
            CStdRequested::None => {
                if !is_cl_like {
                    if self.compiler_check("c11", Vec::<String>::new()) {
                        build_options.push(BuildOption::std("c11"));
                    } else {
                        build_options.push(BuildOption::std("c99"));
                    }
                }
            }
        }

        if target_arch() == "x86" && !is_cl_like {
            if let Some(option) = BuildOption::flag_if_supported(cc_build, "-msse2") {
                build_options.push(option);
            }
        }

        if target_os() == "macos" || target_os() == "darwin" {
            // Certain MacOS system headers are guarded by _POSIX_C_SOURCE and _DARWIN_C_SOURCE
            build_options.push(BuildOption::define("_DARWIN_C_SOURCE", "1"));
        }

        if !is_cl_like && !matches!(cargo_env("OPT_LEVEL").as_str(), "0" | "1" | "2") {
            let path_str = if do_quote_paths {
                format!("\"{}\"", self.manifest_dir.display())
            } else {
                format!("{}", self.manifest_dir.display())
            };

            let flag = format!("-ffile-prefix-map={path_str}=");
            if let Ok(true) = cc_build.is_flag_supported(&flag) {
                emit_warning(format!("Using flag: {flag}"));
                build_options.push(BuildOption::flag(&flag));
            } else {
                emit_warning(
                    "NOTICE: Build environment source paths might be visible in release binary.",
                );
                let flag = format!("-fdebug-prefix-map={path_str}=");
                if let Ok(true) = cc_build.is_flag_supported(&flag) {
                    emit_warning(format!("Using flag: {flag}"));
                    build_options.push(BuildOption::flag(&flag));
                }
            }
        }

        if target_os() == "macos" {
            // This compiler error has only been seen on MacOS x86_64:
            // ```
            // clang: error: overriding '-mmacosx-version-min=13.7' option with '--target=x86_64-apple-macosx14.2' [-Werror,-Woverriding-t-option]
            // ```
            if let Some(option) =
                BuildOption::flag_if_supported(cc_build, "-Wno-overriding-t-option")
            {
                build_options.push(option);
            }
            if let Some(option) = BuildOption::flag_if_supported(cc_build, "-Wno-overriding-option")
            {
                build_options.push(option);
            }
        }
        (is_cl_like, build_options)
    }

    pub fn collect_cc_only_build_options(&self) -> Vec<BuildOption> {
        let mut build_options: Vec<BuildOption> = Vec::new();
        let is_cl_like = compiler_is_cl_like(&self.new_build().get_compiler());
        if !is_cl_like {
            build_options.push(BuildOption::flag("-Wno-unused-parameter"));
            // On emscripten, `-pthread` forces a shared-memory wasm module
            // (requires SharedArrayBuffer); build single-threaded instead.
            if target_os() != "emscripten" {
                build_options.push(BuildOption::flag("-pthread"));
            }
            if target_os() == "linux" || target_os() == "emscripten" {
                build_options.push(BuildOption::define("_XOPEN_SOURCE", "700"));
            } else if target_os() == "nto" || target_os() == "qnx" {
                // QNX hides POSIX extensions such as PTHREAD_RWLOCK_INITIALIZER and
                // struct in6_addr unless _QNX_SOURCE is defined.
                build_options.push(BuildOption::define("_QNX_SOURCE", "1"));
            } else if target_vendor() != "apple" {
                // Needed by illumos
                build_options.push(BuildOption::define("__EXTENSIONS__", "1"));
            }
        }
        if !should_build_jitter_entropy() {
            build_options.push(BuildOption::define("DISABLE_CPU_JITTER_ENTROPY", "1"));
        }
        self.add_includes(&mut build_options);
        self.add_defines(&mut build_options, is_cl_like);

        build_options
    }

    fn add_includes(&self, build_options: &mut Vec<BuildOption>) {
        // The order of includes matters
        if let Some(prefix) = &self.build_prefix {
            build_options.push(BuildOption::define("BORINGSSL_IMPLEMENTATION", "1"));
            build_options.push(BuildOption::define("BORINGSSL_PREFIX", prefix.as_str()));
            build_options.push(BuildOption::include(
                self.manifest_dir.join("generated-include"),
            ));
        }
        build_options.push(BuildOption::include(self.manifest_dir.join("include")));
        build_options.push(BuildOption::include(
            self.manifest_dir.join("aws-lc").join("include"),
        ));
        build_options.push(BuildOption::include(
            self.manifest_dir
                .join("aws-lc")
                .join("third_party")
                .join("s2n-bignum")
                .join("include"),
        ));
        build_options.push(BuildOption::include(
            self.manifest_dir
                .join("aws-lc")
                .join("third_party")
                .join("s2n-bignum")
                .join("s2n-bignum-imported")
                .join("include"),
        ));

        if should_build_jitter_entropy() {
            let jitterentropy_path = self
                .manifest_dir
                .join("aws-lc")
                .join("third_party")
                .join("jitterentropy")
                .join("jitterentropy-library");

            build_options.push(BuildOption::include(&jitterentropy_path));
            build_options.push(BuildOption::include(jitterentropy_path.join("src")));
        }
    }

    pub fn create_builder(&self) -> cc::Build {
        let mut cc_build = self.new_build();
        let build_options = self.collect_cc_only_build_options();
        for option in build_options {
            option.apply_cc(&mut cc_build);
        }
        cc_build
    }

    pub fn prepare_builder(&self) -> cc::Build {
        export_crate_overrides();

        let mut cc_build = self.create_builder();
        if is_no_asm() {
            cc_build.define("OPENSSL_NO_ASM", "1");
        }
        let (_, build_options) = self.collect_universal_build_options(&cc_build, false);
        for option in build_options {
            option.apply_cc(&mut cc_build);
        }
        if is_small() {
            emit_warning(
                "Size-optimized AWS-LC build enabled. Applying OPENSSL_SMALL and disabling AVX-512 assembly.",
            );
            for option in Self::small_c_build_options() {
                option.apply_cc(&mut cc_build);
            }
        }

        // Match the CMake Release/RelWithDebInfo profile, which defines
        // NDEBUG: without it, `assert()` and `AWSLC_ASSERT` checks stay
        // compiled into optimized `cc` builds. `opt-level=0` (Cargo's dev
        // profile) intentionally keeps assertions, like a CMake Debug build.
        if should_define_ndebug(&cargo_env("OPT_LEVEL")) {
            cc_build.define("NDEBUG", "1");
        }

        // Add --noexecstack flag for assembly files to prevent executable stacks
        // This matches the behavior of AWS-LC's CMake build which uses -Wa,--noexecstack
        // See: https://github.com/aws/aws-lc/blob/main/crypto/CMakeLists.txt#L77
        if target_os() == "linux" || target_os().ends_with("bsd") {
            cc_build.asm_flag("-Wa,--noexecstack");
        }

        // `-ffile-prefix-map` does not reach GNU `as` for `.S` sources, so in
        // release-style builds mirror it with `-Wa,--debug-prefix-map=...`.
        if let Some(asm_flag) = asm_debug_prefix_map_flag(&self.manifest_dir) {
            cc_build.asm_flag(asm_flag);
        }

        cc_build
    }

    #[allow(clippy::zero_sized_map_values)]
    fn build_s2n_bignum_source_feature_map() -> HashMap<String, CompilerFeature> {
        let mut source_feature_map: HashMap<String, CompilerFeature> = HashMap::new();
        source_feature_map.insert("sha3_keccak_f1600_alt.S".into(), CompilerFeature::NeonSha3);
        source_feature_map.insert("sha3_keccak2_f1600.S".into(), CompilerFeature::NeonSha3);
        source_feature_map.insert(
            "sha3_keccak4_f1600_alt2.S".into(),
            CompilerFeature::NeonSha3,
        );
        source_feature_map
    }

    #[allow(clippy::unused_self)]
    fn add_defines(&self, build_options: &mut Vec<BuildOption>, is_cl_like: bool) {
        // WIN32_LEAN_AND_MEAN and NOMINMAX are needed for all Windows targets to avoid
        // header type definition errors, no matter the compiler. This matches the behavior
        // in aws-lc/CMakeLists.txt, which defines these for all WIN32 targets
        if target_os() == "windows" {
            build_options.push(BuildOption::define("WIN32_LEAN_AND_MEAN", ""));
            build_options.push(BuildOption::define("NOMINMAX", ""));
        }

        // Suppress MSVC CRT deprecation warnings (fopen, getenv, strerror, etc.).
        // This applies to any compiler targeting the MSVC environment since the
        // warnings originate from the Windows SDK/CRT headers, not the compiler,
        // so it is keyed on the target ABI rather than the driver mode.
        if target_is_msvc() {
            build_options.push(BuildOption::define("_CRT_SECURE_NO_WARNINGS", "1"));
        }

        // MSVC STL macros: only meaningful when compiling in cl driver mode.
        if is_cl_like {
            build_options.push(BuildOption::define("_HAS_EXCEPTIONS", "0"));
            build_options.push(BuildOption::define(
                "_STL_EXTRA_DISABLED_WARNINGS",
                "4774 4987",
            ));
        }

        // Target Windows 7 (0x0601 == _WIN32_WINNT_WIN7) for any win7 target triple.
        if target().contains("-win7-windows-") {
            build_options.push(BuildOption::define("_WIN32_WINNT", "0x0601"));
            emit_warning(format!(
                "Setting _WIN32_WINNT to _WIN32_WINNT_WIN7 for {} target",
                target()
            ));

            // Additional workaround for MinGW: the upstream C source
            // (crypto/rand_extra/windows.c) gates the Win7 compat path
            // (BCryptGenRandom) with `!defined(__MINGW32__)`, which prevents MinGW
            // from using it even when `_WIN32_WINNT` targets Win7. We define
            // AWSLC_WINDOWS_7_COMPAT directly to bypass that guard until the
            // upstream fix lands: https://github.com/aws/aws-lc/pull/3239
            if !is_cl_like {
                build_options.push(BuildOption::define("AWSLC_WINDOWS_7_COMPAT", ""));
            }
        }
    }

    /// Compiles jitterentropy at `-O0`. The CFLAGS/CPPFLAGS guards span the builder's whole
    /// lifetime because which `cc` call first reads the environment varies by
    /// release (#1064, #1252).
    fn compile_jitter_entropy(
        &self,
        is_cl_like: bool,
        sources: &[PathBuf],
    ) -> Result<Vec<PathBuf>, cc::Error> {
        let je_cflags_guards = Self::jitter_entropy_cflags_guards(is_cl_like);
        let mut je_builder = self.prepare_jitter_entropy_builder(&je_cflags_guards, is_cl_like);
        je_builder.flag(format!(
            "{}{}",
            if is_cl_like { "/FI" } else { "-include" },
            self.manifest_dir
                .join("generated-include")
                .join("openssl")
                .join("boringssl_prefix_symbols.h")
                .display()
        ));
        je_builder.files(sources);
        je_builder.try_compile_intermediates()
    }

    /// The returned builder must not outlive `_cflags_guards`.
    fn prepare_jitter_entropy_builder(
        &self,
        _cflags_guards: &JitterEntropyCflagsGuards,
        is_cl_like: bool,
    ) -> cc::Build {
        // See: https://github.com/aws/aws-lc/blob/2294510cd0ecb2d5946461e3dbb038363b7b94cb/third_party/jitterentropy/CMakeLists.txt#L19-L35
        let mut build_options: Vec<BuildOption> = Vec::new();
        self.add_includes(&mut build_options);
        self.add_defines(&mut build_options, is_cl_like);

        let mut je_builder = cc::Build::new();
        for option in build_options {
            option.apply_cc(&mut je_builder);
        }

        je_builder.define("AWSLC", "1");
        if target_os() == "macos" || target_os() == "darwin" {
            // Certain MacOS system headers are guarded by _POSIX_C_SOURCE and _DARWIN_C_SOURCE
            je_builder.define("_DARWIN_C_SOURCE", "1");
        }
        // Only enable PIC on non-Windows targets. Windows doesn't support -fPIC.
        if target_os() != "windows" {
            je_builder.pic(true);
        }
        for &flag in Self::jitter_entropy_dialect_flags(is_cl_like) {
            je_builder.flag(flag);
        }

        // Jitter uses a separate `cc::Build`, so it needs its own path-mapping
        // flags even when the main builder already has them. Apply them here
        // unconditionally because jitter is always compiled at `-O0`.
        for option in self.collect_path_reproducibility_options(&je_builder, is_cl_like) {
            option.apply_cc(&mut je_builder);
        }
        je_builder
    }

    /// Returns path-reproducibility flags for the configured compiler.
    /// These rewrite DWARF source paths and `__FILE__`; clang may also need
    /// extra stripping for `UBSan` metadata. Returns an empty `Vec` in cl
    /// driver mode, which has no equivalent flags.
    fn collect_path_reproducibility_options(
        &self,
        cc_build: &cc::Build,
        is_cl_like: bool,
    ) -> Vec<BuildOption> {
        let mut opts: Vec<BuildOption> = Vec::new();
        if is_cl_like {
            return opts;
        }

        let path_str = self.manifest_dir.display().to_string();

        // Prefer the flag that rewrites both `__FILE__` and DWARF; older GCC
        // may only support `-fdebug-prefix-map`.
        let file_flag = format!("-ffile-prefix-map={path_str}=");
        if cc_build.is_flag_supported(&file_flag).unwrap_or(false) {
            opts.push(BuildOption::flag(&file_flag));
        } else {
            let dbg_flag = format!("-fdebug-prefix-map={path_str}=");
            if cc_build.is_flag_supported(&dbg_flag).unwrap_or(false) {
                opts.push(BuildOption::flag(&dbg_flag));
            }
        }

        // Clang UBSan metadata can still carry the full source path at `-O0`.
        if let Some(opt) = BuildOption::flag_if_supported(
            cc_build,
            "-fsanitize-undefined-strip-path-components=-1",
        ) {
            opts.push(opt);
        }

        opts
    }

    /// Dialect-specific compiler flags for the jitterentropy sub-build.
    ///
    /// Keyed on compiler driver mode: `clang-cl` rejects the GNU-only
    /// `--param ssp-buffer-size=4` pair, while plain `clang` rejects the
    /// cl-style `-Od`/`-W4` flags. See: <https://github.com/aws/aws-lc-rs/issues/1146>
    fn jitter_entropy_dialect_flags(is_cl_like: bool) -> &'static [&'static str] {
        if is_cl_like {
            &["-Od", "-W4", "-DYNAMICBASE"]
        } else {
            &[
                "-fwrapv",
                "--param",
                "ssp-buffer-size=4",
                "-fvisibility=hidden",
                "-Wcast-align",
                "-Wmissing-field-initializers",
                "-Wshadow",
                "-Wswitch-enum",
                "-Wextra",
                "-Wall",
                "-pedantic",
                // Compilation will fail if optimizations are enabled.
                "-O0",
                "-fwrapv",
                "-Wconversion",
            ]
        }
    }

    /// The cc crate appends CPPFLAGS (since cc 1.12.0, rust-lang/cc-rs#2115) and
    /// then CFLAGS at the end of the compiler command line, which means their
    /// optimization flags override build script flags. Jitterentropy MUST be
    /// compiled with -O0, so we temporarily override both to replace any
    /// optimization flags with -O0.
    ///
    /// Every variable cc reads must be filtered (see `cc_env_flags_names`); missing
    /// the raw-triple spelling was <https://github.com/aws/aws-lc-rs/issues/1205>.
    fn jitter_entropy_cflags_guards(is_cl_like: bool) -> JitterEntropyCflagsGuards {
        let filter_flags = |value: &str| -> String {
            let filtered: String = crate::split_flag_tokens(value)
                .into_iter()
                .filter(|flag| !is_optimization_flag(flag))
                .collect::<Vec<_>>()
                .join(" ");
            if is_cl_like {
                format!("{filtered} -Od").trim().to_string()
            } else {
                format!("{filtered} -O0 -U_FORTIFY_SOURCE")
                    .trim()
                    .to_string()
            }
        };

        JitterEntropyCflagsGuards(
            cc_env_flags_names()
                .into_iter()
                .filter_map(|name| {
                    // A non-UTF8 value must not skip filtering silently
                    // (unfiltered flags would defeat the mandatory -O0):
                    // filter its lossy rendering for the duration of the
                    // jitterentropy compile — EnvGuard now restores the
                    // original bytes afterwards — and warn.
                    let value = match env::var(&name) {
                        Ok(value) => value,
                        Err(env::VarError::NotPresent) => return None,
                        Err(env::VarError::NotUnicode(os)) => {
                            emit_warning(format!(
                                "{name} is not valid UTF-8; filtering a lossy rendering \
                                 for the jitterentropy build (original restored afterwards)."
                            ));
                            os.to_string_lossy().into_owned()
                        }
                    };
                    Some(EnvGuard::new(&name, filter_flags(&value)))
                })
                .collect(),
        )
    }

    fn add_all_files(&self, sources: &[&'static str], cc_build: &mut cc::Build) {
        let is_cl_like = compiler_is_cl_like(&cc_build.get_compiler());

        // `-include<file>` (joined) is accepted by GCC, Clang and QNX's qcc driver; qcc rejects `--include=`.
        let force_include_option = if is_cl_like { "/FI" } else { "-include" };
        // s2n-bignum is compiled separately due to needing extra flags
        let mut s2n_bignum_builder = cc_build.clone();
        s2n_bignum_builder.flag(format!(
            "{}{}",
            force_include_option,
            self.manifest_dir
                .join("generated-include")
                .join("openssl")
                .join("boringssl_prefix_symbols_asm.h")
                .display()
        ));
        s2n_bignum_builder.define("S2N_BN_HIDE_SYMBOLS", "1");

        // CPU Jitter Entropy is compiled separately due to needing specific flags.
        let build_jitter_entropy = should_build_jitter_entropy();
        let mut jitter_entropy_sources: Vec<PathBuf> = Vec::new();

        let mut build_options = vec![];
        self.add_includes(&mut build_options);
        let mut nasm_builder = NasmBuilder::new(self.manifest_dir.clone(), self.out_dir.clone());

        for option in &build_options {
            option.apply_nasm(&mut nasm_builder);
        }
        if is_small() {
            for option in Self::small_nasm_build_options() {
                option.apply_nasm(&mut nasm_builder);
            }
            if use_prebuilt_nasm() {
                // Prebuilt objects were assembled without the small-mode
                // defines; pairing them with small-mode C code is an ABI
                // mismatch. This was previously a warning and the build
                // proceeded anyway -- fail closed instead. Installing
                // NASM (so the objects are assembled from source with the
                // correct defines) or disabling small mode both work.
                panic!(
                    "OPENSSL_SMALL is enabled but the prebuilt NASM objects cannot \
                     apply size-optimization definitions. Install NASM, or unset \
                     {} (and avoid opt-level s/z automatic small mode).",
                    crate_env_var_name("SMALL")
                );
            }
        }

        let s2n_bignum_source_feature_map = Self::build_s2n_bignum_source_feature_map();
        let compiler_features = self.compiler_features.take();
        for source in sources {
            let source_path = self.manifest_dir.join("aws-lc").join(source);
            let is_s2n_bignum = std::path::Path::new(source).starts_with("third_party/s2n-bignum");
            let is_jitter_entropy =
                std::path::Path::new(source).starts_with("third_party/jitterentropy");

            if !source_path.is_file() {
                // A listed source that does not exist means a partial
                // checkout or a stale source list. Previously this only
                // warned and silently produced an incomplete archive;
                // fail the build instead (link errors for the missing
                // symbols would otherwise surface only in the opt-in
                // whole-archive CI mode, if at all).
                panic!(
                    "Listed AWS-LC source file does not exist: {}. \
                     Did you initialize the git submodules \
                     (`git submodule update --init --recursive`)?",
                    source_path.display()
                );
            }
            if is_s2n_bignum {
                let filename: String = source_path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();

                if let Some(compiler_feature) = s2n_bignum_source_feature_map.get(&filename) {
                    if compiler_features.contains(compiler_feature) {
                        s2n_bignum_builder.file(source_path);
                    } else {
                        emit_warning(format!(
                            "Skipping due to missing compiler features: {:?}",
                            source_path.as_os_str()
                        ));
                    }
                } else {
                    s2n_bignum_builder.file(source_path);
                }
            } else if is_jitter_entropy {
                // Only compile if not disabled.
                if build_jitter_entropy {
                    jitter_entropy_sources.push(source_path);
                }
            } else if source_path.extension() == Some("asm".as_ref()) {
                nasm_builder.file(source_path);
            } else {
                cc_build.file(source_path);
            }
        }
        self.compiler_features.set(compiler_features);
        // The s2n-bignum and NASM sub-builds are independent; overlap them
        // instead of running one after the other. Jitterentropy stays
        // sequential after both: its CFLAGS guards mutate the process
        // environment, which must not race the other sub-builds' compiler
        // lookups.
        let (s2n_bignum_object_files, nasm_object_files) = std::thread::scope(|scope| {
            let s2n_handle = scope.spawn(|| s2n_bignum_builder.compile_intermediates());
            let nasm_object_files = nasm_builder.compile_intermediates();
            let s2n_bignum_object_files = s2n_handle
                .join()
                .expect("s2n-bignum compilation thread panicked");
            (s2n_bignum_object_files, nasm_object_files)
        });
        for object in s2n_bignum_object_files {
            cc_build.object(object);
        }
        if build_jitter_entropy {
            let jitter_entropy_object_files = self
                .compile_jitter_entropy(is_cl_like, &jitter_entropy_sources)
                .unwrap_or_else(|e| panic!("Failed to compile jitterentropy: {e}"));
            for object in jitter_entropy_object_files {
                cc_build.object(object);
            }
        }
        for object in nasm_object_files {
            cc_build.object(object);
        }
    }

    /// Files and directories whose contents can affect the `cc` build.
    /// Must stay in sync with the `cargo:rerun-if-changed` list emitted by
    /// `emit_source_build_metadata` and the include paths in `add_includes`.
    fn input_roots(&self) -> Vec<PathBuf> {
        [
            "aws-lc/crypto",
            "aws-lc/generated-src",
            "aws-lc/include",
            "aws-lc/third_party",
            "aws-lc/tests/compiler_features_tests",
            "builder/prebuilt-nasm",
            "generated-include",
            "include",
        ]
        .iter()
        .map(|path| self.manifest_dir.join(path))
        .collect()
    }

    fn stamp_path(&self) -> PathBuf {
        self.out_dir.join(".aws-lc-sys-cc-build-stamp")
    }

    /// Hash of every input that changes the compiled archive but is not
    /// captured by input file mtimes: profile, feature-derived defines,
    /// compiler/flag environment, and the builder-logic version.
    fn build_stamp(&self, lib_name: &str) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        lib_name.hash(&mut hasher);
        self.build_prefix.hash(&mut hasher);
        for var in ["OPT_LEVEL", "DEBUG", "PROFILE", "TARGET", "HOST"] {
            env::var(var).ok().hash(&mut hasher);
        }
        is_small().hash(&mut hasher);
        is_no_asm().hash(&mut hasher);
        format!("{:?}", requested_c_std()).hash(&mut hasher);
        should_build_jitter_entropy().hash(&mut hasher);
        is_link_whole_archive().hash(&mut hasher);
        // Every compiler/flag variable `cc` might consult, including
        // target-suffixed spellings, without enumerating them here.
        // `vars_os` (not `vars`): a non-UTF8 variable anywhere in the
        // environment must not panic the build script. The filter strips
        // `TARGET_`/`HOST_` kind prefixes so `TARGET_CC`, `HOST_AR`,
        // etc. are covered, matches the whole `AWS_LC_` family (both
        // `AWS_LC_SYS_*` and `AWS_LC_FIPS_SYS_*`), and includes `PATH`
        // (toolchain identity when the compiler is named, not pathed).
        let mut relevant: Vec<(std::ffi::OsString, std::ffi::OsString)> = env::vars_os()
            .filter(|(key, _)| {
                let key_lossy = key.to_string_lossy();
                let stripped = key_lossy
                    .strip_prefix("TARGET_")
                    .or_else(|| key_lossy.strip_prefix("HOST_"))
                    .unwrap_or(&key_lossy);
                stripped.starts_with("CC")
                    || stripped.starts_with("CXX")
                    || stripped.starts_with("CFLAGS")
                    || stripped.starts_with("CPPFLAGS")
                    || stripped.starts_with("AR")
                    || stripped.starts_with("RANLIB")
                    || key_lossy.starts_with("AWS_LC_")
                    || key_lossy == "PATH"
            })
            .collect();
        relevant.sort();
        relevant.hash(&mut hasher);
        // Resolved compiler identity (path + inherited args): switching
        // toolchains via `PATH` alone must invalidate the stamp.
        if let Ok(tool) = self.new_build().try_get_compiler() {
            tool.path().hash(&mut hasher);
            for arg in tool.args() {
                arg.hash(&mut hasher);
            }
        }
        // Builder-logic version: bump whenever a change to this file ALTERS
        // the compiled archive (flags, defines, file lists, ...). Comment
        // or refactoring-only changes must not invalidate the stamp, or
        // every builder edit would force a full libcrypto rebuild. (An
        // explicit version is used instead of the build-script binary's
        // mtime for exactly that reason.) v2: env coverage widened above
        // (archives stamped under v1 may have ignored relevant inputs).
        const BUILD_STAMP_LOGIC_VERSION: u64 = 2;
        BUILD_STAMP_LOGIC_VERSION.hash(&mut hasher);
        hasher.finish()
    }

    /// Path of the built archive for `lib_name`'s library.
    fn archive_path(&self) -> PathBuf {
        let archive_name = crate::OutputLib::Crypto.libname(&self.build_prefix);
        self.out_dir
            .join(self.output_lib_type.library_filename(&archive_name))
    }

    /// Stamp file contents: three lines binding a reusable archive to
    /// exactly the inputs that produced it —
    /// 1. `build_stamp` (profile/env/compiler identity/logic version),
    /// 2. content fingerprint of every input file (detects changes
    ///    applied with preserved mtimes, unlike an mtime comparison),
    /// 3. content hash of the archive itself (detects a replaced or
    ///    tampered archive paired with an old stamp).
    fn stamp_contents(&self, lib_name: &str) -> Option<String> {
        let source_fp = input_fingerprint_under(&self.input_roots())?;
        let archive_fp = hash_file_contents(&self.archive_path())?;
        Some(format!(
            "{}\n{source_fp}\n{archive_fp}\n",
            self.build_stamp(lib_name)
        ))
    }

    /// Whether the archive from a previous build-script run can be reused:
    /// it exists, and its recorded stamp matches the current build stamp,
    /// the current input-content fingerprint, and the archive's current
    /// content hash. Any unreadable input or stamp mismatch means
    /// "not fresh" (recompile) — never the reverse. `cc` itself recompiles
    /// every file it is handed on each script run, so without this check
    /// any rerun costs a full libcrypto recompile.
    fn archive_is_fresh(&self, lib_name: &str) -> bool {
        if self.output_lib_type != OutputLibType::Static {
            return false;
        }
        let archive_path = self.archive_path();
        if !archive_path.is_file() {
            return false;
        }
        let Ok(stored_stamp) = std::fs::read_to_string(self.stamp_path()) else {
            return false;
        };
        let Some(expected) = self.stamp_contents(lib_name) else {
            return false;
        };
        stored_stamp == expected
    }

    fn build_library(&self, sources: &[&'static str]) {
        let lib_name = if let Some(prefix) = &self.build_prefix {
            format!("{}_crypto", prefix.as_str())
        } else {
            "crypto".to_string()
        };

        // Emit `cc`'s env `rerun-if-env-changed` directives even on the
        // fresh-archive path: they are what makes Cargo rerun this script
        // when CC/CFLAGS change, after which the stamp check in
        // `archive_is_fresh` decides whether to rebuild. `prepare_builder`
        // calls this again on the rebuild path; duplicate directives are
        // harmless.
        export_crate_overrides();
        if self.archive_is_fresh(&lib_name) {
            emit_warning(format!(
                "Skipping {lib_name} rebuild: archive is up to date."
            ));
            println!("cargo:rustc-link-search=native={}", self.out_dir.display());
            println!(
                "cargo:rustc-link-lib={}={lib_name}",
                self.output_lib_type.rust_link_lib_kind()
            );
            return;
        }

        let mut cc_build = self.prepare_builder();
        self.run_compiler_checks(&mut cc_build);

        self.add_all_files(sources, &mut cc_build);

        // When whole-archive linking is requested, suppress cc-rs's automatic
        // emission of `cargo:rustc-link-{lib,search}=` so we can emit our own
        // directives with the `+whole-archive` modifier (which cc-rs has no
        // way to express). cc still performs the actual compilation and
        // archive creation; only the metadata output is silenced.
        if is_link_whole_archive() {
            cc_build.cargo_metadata(false);
        }
        cc_build.compile(&lib_name);
        if is_link_whole_archive() {
            emit_warning(format!(
                "AWS_LC_SYS_LINK_WHOLE_ARCHIVE set: linking '{lib_name}' with +whole-archive"
            ));
            println!("cargo:rustc-link-search=native={}", self.out_dir.display());
            println!(
                "cargo:rustc-link-lib={}={lib_name}",
                self.output_lib_type.rust_link_lib_kind()
            );
        }

        // Record the stamp only after a successful compile, so a failed
        // or interrupted build never marks a stale archive as fresh. A
        // stamp that cannot be computed or written is loud (the next
        // build simply recompiles), never silent.
        match self.stamp_contents(&lib_name) {
            Some(contents) => {
                if let Err(e) = std::fs::write(self.stamp_path(), contents) {
                    emit_warning(format!(
                        "Failed to write archive stamp {}: {e}; the next build will recompile.",
                        self.stamp_path().display()
                    ));
                }
            }
            None => {
                emit_warning(
                    "Could not fingerprint build inputs/archive for the archive stamp; \
                     the next build will recompile.",
                );
            }
        }
    }

    // This performs basic checks of compiler capabilities and sets an appropriate flag on success.
    // This should be kept in alignment with the checks performed by AWS-LC's CMake build.
    // See: https://github.com/search?q=repo%3Aaws%2Faws-lc%20check_compiler&type=code
    fn compiler_check<T, S>(&self, basename: &str, extra_flags: T) -> bool
    where
        T: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut ret_val = false;
        let output_dir = self.out_dir.join(format!("out-{basename}"));
        let source_file = self
            .manifest_dir
            .join("aws-lc")
            .join("tests")
            .join("compiler_features_tests")
            .join(format!("{basename}.c"));
        if !source_file.exists() {
            // A missing probe source is a broken checkout, not "feature
            // absent": previously this warned and then probed anyway,
            // silently degrading alignment/atomics fallbacks. Fail loudly.
            panic!(
                "Compiler-feature probe source is missing: {}. \
                 Did you initialize the git submodules \
                 (`git submodule update --init --recursive`)?",
                source_file.display()
            );
        }
        let mut cc_build = self.new_build();
        cc_build
            .file(source_file)
            .warnings_into_errors(true)
            .out_dir(&output_dir);
        for flag in extra_flags {
            let flag = flag.as_ref();
            cc_build.flag(flag);
        }

        // GNU-style flag, so gated on the actual compiler family.
        let compiler = cc_build.get_compiler();
        if compiler.is_like_gnu() || compiler.is_like_clang() {
            cc_build.flag("-Wno-unused-parameter");
        }
        let result = cc_build.try_compile_intermediates();

        if result.is_ok() {
            ret_val = true;
        }
        if fs::remove_dir_all(&output_dir).is_err() {
            emit_warning(format!("Failed to remove {}", output_dir.display()));
        }
        emit_warning(format!(
            "Compilation of '{basename}.c' {} - {:?}.",
            if ret_val { "succeeded" } else { "failed" },
            result
        ));
        ret_val
    }

    // Detects a GCC bug that causes `memcmp` to erroneously consider two unequal regions of
    // memory to be equal. See: https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189
    // Mirrors the `check_run` performed by AWS-LC's CMake build:
    // https://github.com/search?q=repo%3Aaws%2Faws-lc%20check_run&type=code
    //
    // The check is layered:
    //   1. Skipped for non-GCC compilers; the bug is GCC-specific.
    //   2. Skipped for GCC versions outside the affected range (9.0-9.3, 10.0-10.1);
    //      an undeterminable version is conservatively treated as affected.
    //   3. If the compiler may be affected but the probe cannot run (cross-compile,
    //      probe build/launch failure), the build fails closed -- a silently
    //      miscompiling `memcmp` is fatal for MAC/signature comparisons and must
    //      not ship because of an environmental probe failure. Set
    //      `<crate>_ALLOW_UNVERIFIED_MEMCMP=1` to accept the risk and proceed.
    //   4. A probe that builds, runs, and demonstrates the miscompilation always
    //      fails the build (the override does not apply to a known bug).
    fn memcmp_check(&self) {
        let allow_unverified = env_crate_var_to_bool("ALLOW_UNVERIFIED_MEMCMP").unwrap_or(false);

        // User CFLAGS/CPPFLAGS are intentionally excluded (#1132): they have no bearing on whether
        // the compiler contains the bug and can break the probe's compile+link (e.g.,
        // -flto=thin without -fuse-ld=lld). The cc crate's computed default flags ARE kept:
        // dropping them broke hardened PIE builds (-fPIC, #1168) and AIX (-maix64, #1170).
        // cc reads the CFLAGS/CPPFLAGS env vars eagerly inside get_compiler(), so guarding them for
        // just this call removes exactly the user-provided flags.
        let memcmp_tool = {
            let _cflags_guards = cflags_ignore_guards();
            let mut probe_build = cc::Build::default();
            // -O3 is required to trigger the bug; the build profile's opt level may be lower.
            probe_build.opt_level(3);
            probe_build.get_compiler()
        };

        // (1) The bug is GCC-specific.
        if !memcmp_tool.is_like_gnu() {
            return;
        }

        // (2) Distributions backport fixes, so the version gate only decides whether the
        // compiler *may* be affected; the probe decides whether it actually is. An
        // undeterminable version is treated as "may be affected" (fail closed below
        // if the probe also cannot run).
        let may_be_affected = match gcc_version(&memcmp_tool) {
            Some(version) if !gcc_version_may_have_memcmp_bug(&version) => return,
            Some(version) => {
                emit_warning(format!(
                    "GCC {version} may contain a memcmp-related bug \
                    (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189); probing the compiler."
                ));
                true
            }
            None => {
                emit_warning(
                    "Could not determine GCC version for the memcmp bug check; \
                     probing the compiler (treating it as potentially affected).",
                );
                true
            }
        };
        debug_assert!(may_be_affected);

        // (3a) Cross-compiling: the probe binary cannot run on the build host.
        if is_cross_compiling() {
            if allow_unverified {
                emit_warning(
                    "Cross-compiling with a potentially memcmp-bug-affected GCC and \
                     ALLOW_UNVERIFIED_MEMCMP=1 set; skipping the GCC memcmp bug check.",
                );
                return;
            }
            panic!(
                "Cross-compiling with a GCC that may contain the memcmp bug \
                 (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189), so the probe \
                 cannot run on the build host to verify the compiler. \
                 Use a GCC >= 10.2 / 9.4 (or a non-GCC compiler), provide a target \
                 runner, or set {}=1 to proceed without verification.",
                crate_env_var_name("ALLOW_UNVERIFIED_MEMCMP")
            );
        }

        let basename = "memcmp_invalid_stripped_check";
        let exec_path = out_dir().join(basename);
        let mut memcmp_compile_args: Vec<std::ffi::OsString> = memcmp_tool.args().to_vec();

        // The probe links an executable; honor LDFLAGS for linker configuration (#958).
        if let Ok(ldflags) = std::env::var("LDFLAGS") {
            for flag in ldflags.split_whitespace() {
                memcmp_compile_args.push(flag.into());
            }
        }

        memcmp_compile_args.push(
            self.manifest_dir
                .join("aws-lc")
                .join("tests")
                .join("compiler_features_tests")
                .join(format!("{basename}.c"))
                .into_os_string(),
        );
        memcmp_compile_args.push("-Wno-unused-parameter".into());
        memcmp_compile_args.push("-o".into());
        memcmp_compile_args.push(exec_path.clone().into_os_string());
        let memcmp_args: Vec<_> = memcmp_compile_args
            .iter()
            .map(std::ffi::OsString::as_os_str)
            .collect();
        let memcmp_compile_result =
            execute_command(memcmp_tool.path().as_os_str(), memcmp_args.as_slice());

        // (3b) A probe that fails to build fails closed (unless overridden):
        // the compiler may be affected and we could not verify it.
        if !memcmp_compile_result.status {
            let detail = format!(
                "Unable to build the memcmp probe for a potentially affected GCC \
                (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189).\n\
                COMPILER: {}\n\
                ARGS: {:?}\n\
                EXECUTED: {}\n\
                ERROR: {}\n\
                OUTPUT: {}\n\
                ",
                memcmp_tool.path().display(),
                memcmp_args.as_slice(),
                memcmp_compile_result.executed,
                memcmp_compile_result.stderr,
                memcmp_compile_result.stdout
            );
            if allow_unverified {
                emit_warning(format!(
                    "{detail}\nSkipping the GCC memcmp bug check because {}=1 is set.",
                    crate_env_var_name("ALLOW_UNVERIFIED_MEMCMP")
                ));
                return;
            }
            panic!(
                "{detail}\nRefusing to build with a potentially buggy memcmp. \
                 Fix the probe environment (compiler/linker flags), use GCC >= 10.2 / 9.4, \
                 or set {}=1 to proceed without verification.",
                crate_env_var_name("ALLOW_UNVERIFIED_MEMCMP")
            );
        }

        let result = execute_command(exec_path.as_os_str(), &[]);
        if result.executed {
            // (5) The probe demonstrated the miscompilation; fail the build.
            assert!(
                result.status,
                "### COMPILER BUG DETECTED ###\nYour compiler ({}) is not supported due to a memcmp related bug reported in \
                https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189. \
                We strongly recommend against using this compiler. \n\
                EXIT CODE: {:?}\n\
                ERROR: {}\n\
                OUTPUT: {}\n\
                ",
                memcmp_tool.path().display(),
                result.exit_code,
                result.stderr,
                result.stdout
            );
        } else if allow_unverified {
            // Failure to launch the probe (e.g., a noexec build directory)
            // only proceeds with the explicit override (see (3) above).
            emit_warning(format!(
                "Unable to execute the memcmp probe; skipping the GCC memcmp bug check \
                (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189) because {}=1 is set. \
                ERROR: {:?}",
                crate_env_var_name("ALLOW_UNVERIFIED_MEMCMP"),
                result.spawn_error
            ));
        } else {
            panic!(
                "Unable to execute the memcmp probe for a potentially affected GCC \
                (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189): {:?}. \
                Refusing to build with a potentially buggy memcmp. \
                Fix the probe environment (e.g. a noexec build directory), \
                use GCC >= 10.2 / 9.4, or set {}=1 to proceed without verification.",
                result.spawn_error,
                crate_env_var_name("ALLOW_UNVERIFIED_MEMCMP")
            );
        }
        let _ = fs::remove_file(exec_path);
    }
    /// Verifies the compiler can compile a trivial translation unit at
    /// all. Feature probes distinguish "probe failed" from "feature
    /// absent" only if the environment is known-good: if even this
    /// fails, every subsequent probe failure is meaningless, so fail
    /// the build here with the compiler error instead of silently
    /// applying weaker fallbacks based on garbage probe results.
    fn verify_compiler_works(&self) {
        let probe_dir = self.out_dir.join("out-compiler_sanity_check");
        let source_file = probe_dir.join("compiler_sanity_check.c");
        if let Err(e) = std::fs::create_dir_all(&probe_dir)
            .and_then(|()| std::fs::write(&source_file, "int aws_lc_sys_compiler_sanity;\n"))
        {
            panic!(
                "Failed to write compiler sanity probe {}: {e}",
                source_file.display()
            );
        }
        let mut probe_build = self.new_build();
        probe_build.file(&source_file).out_dir(&probe_dir);
        let result = probe_build.try_compile_intermediates();
        let _ = fs::remove_dir_all(&probe_dir);
        if let Err(e) = result {
            panic!(
                "Compiler sanity check failed; refusing to guess compiler-feature \
                 probe results with a broken compiler environment: {e}"
            );
        }
    }

    fn run_compiler_checks(&self, cc_build: &mut cc::Build) {
        self.verify_compiler_works();
        if self.compiler_check("stdalign_check", Vec::<&'static str>::new()) {
            cc_build.define("AWS_LC_STDALIGN_AVAILABLE", Some("1"));
        }
        // Only run builtin_swap_check for GCC/Clang (matching CMake). On MSVC,
        // try_compile_intermediates succeeds but __builtin_bswap* are unresolved at
        // link time. Without this guard the define is set and crypto/internal.h skips
        // the correct _MSC_VER path that uses _byteswap_* intrinsics.
        if !target_is_msvc()
            && self.compiler_check("builtin_swap_check", Vec::<&'static str>::new())
        {
            cc_build.define("AWS_LC_BUILTIN_SWAP_SUPPORTED", Some("1"));
        }
        if target_arch() == "aarch64"
            && self.compiler_check("neon_sha3_check", vec!["-march=armv8.4-a+sha3"])
        {
            let mut compiler_features = self.compiler_features.take();
            compiler_features.push(CompilerFeature::NeonSha3);
            self.compiler_features.set(compiler_features);
            cc_build.define("MY_ASSEMBLER_SUPPORTS_NEON_SHA3_EXTENSION", Some("1"));
        }
        if target_os() == "linux" || target_os() == "android" {
            if self.compiler_check("linux_random_h", Vec::<&'static str>::new()) {
                cc_build.define("HAVE_LINUX_RANDOM_H", Some("1"));
            } else if self.compiler_check("linux_random_h", vec!["-DDEFINE_U32"]) {
                cc_build.define("HAVE_LINUX_RANDOM_H", Some("1"));
                cc_build.define("AWS_LC_URANDOM_NEEDS_U32", Some("1"));
            }
        }
        self.memcmp_check();
    }
}

/// The `CFLAGS`- and `CPPFLAGS`-family env var names the cc crate consults. cc
/// reads `CPPFLAGS` only since 1.12.0 (rust-lang/cc-rs#2115), placing its flags
/// right before those from `CFLAGS`; guarding it is a no-op on older releases.
///
/// cc's `envflags` collects flags from EVERY form that is set, so overriding or
/// suppressing user flags must handle all of them (see `target_env_names`).
pub(crate) fn cc_env_flags_names() -> Vec<String> {
    ["CFLAGS", "CPPFLAGS"]
        .into_iter()
        .flat_map(target_env_names)
        .collect()
}

/// Every form of `var` that cc's `target_envs` may consult -- including the
/// raw-triple spelling (`CFLAGS_aarch64-apple-darwin`), which a shell cannot
/// usually export but a process can set via `setenv` (#1205). cc reads the
/// `TARGET_` form when cross-compiling and the `HOST_` form otherwise; both are
/// listed so that callers need not know which applies.
fn target_env_names(var: &str) -> Vec<String> {
    let mut names = crate::cc_env_names_for_kinds(var, &["HOST", "TARGET"]);
    // Also guard the legacy dash-only spelling; supported cc releases normalize
    // both dashes and dots.
    let legacy = format!("{var}_{}", target().replace('-', "_"));
    if !names.contains(&legacy) {
        names.insert(1, legacy);
    }
    names
}

/// Flags that alter optimization/codegen and must not leak into the
/// jitterentropy build (which forces `-O0`): optimization levels, LTO
/// (`-flto*`, `-ffat-lto-objects`, MSVC `/GL`), and sanitizers
/// (`-fsanitize*`, which would also break its runtime self-tests).
pub(crate) fn is_optimization_flag(flag: &str) -> bool {
    flag.starts_with("-O")
        || flag.starts_with("/O")
        || flag.starts_with("/GL")
        || crate::is_lto_flag(flag)
        || flag.starts_with("-fsanitize")
        || flag.starts_with("/fsanitize")
}

/// Filtered `CFLAGS`/`CPPFLAGS` overrides for the jitterentropy build, restored on
/// drop. A distinct type so only these guards satisfy `prepare_jitter_entropy_builder`.
struct JitterEntropyCflagsGuards(#[allow(dead_code)] Vec<EnvGuard>);

/// Temporarily removes every `CFLAGS`- and `CPPFLAGS`-family env var the cc crate
/// consults (see its `target_envs`), so that `cc::Build::get_compiler()` computes
/// only the target's default flags. `cc` concatenates all set variants, so all must go.
fn cflags_ignore_guards() -> Vec<EnvGuard> {
    cc_env_flags_names()
        .iter()
        .map(|name| EnvGuard::remove(name))
        .collect()
}

/// Whether the DWARF path-stripping assembler flag applies to this target and
/// profile, independent of the compiler: only GNU `as` targets, only release-style
/// profiles, and `-Wa,...` must stay a single bare token (no spaces).
fn asm_debug_prefix_map_applies(target_os: &str, opt_level: &str, manifest_dir: &Path) -> bool {
    (target_os == "linux" || target_os.ends_with("bsd"))
        && !matches!(opt_level, "0" | "1" | "2")
        && !manifest_dir.to_string_lossy().contains(' ')
}

/// The GNU `as` flag that strips `manifest_dir` from DWARF emitted for `.S`
/// sources, or `None` when it must not be used.
///
/// Gated on the compiler family, not a flag probe: GCC does not forward
/// `-ffile-prefix-map` to `as`, while clang's integrated assembler honors it
/// directly and rejects `--debug-prefix-map` -- but only diagnoses it when a job
/// reaches the assembler, which a C probe under `-flto` never does. The remaining
/// probe, run with user `CFLAGS`/`CPPFLAGS` suppressed, only guards a GNU `as`
/// predating the option (binutils 2.26).
/// See: <https://github.com/aws/aws-lc-rs/issues/1211>
pub(crate) fn asm_debug_prefix_map_flag(manifest_dir: &Path) -> Option<String> {
    if !asm_debug_prefix_map_applies(&target_os(), &cargo_env("OPT_LEVEL"), manifest_dir) {
        return None;
    }

    let flag = format!("-Wa,--debug-prefix-map={}=", manifest_dir.display());

    let _cflags_guards = cflags_ignore_guards();
    let probe_build = cc::Build::default();
    // `try_get_compiler` so an unresolvable compiler cannot panic the build script.
    let Ok(compiler) = probe_build.try_get_compiler() else {
        return None;
    };
    if !compiler.is_like_gnu() {
        return None;
    }
    if !probe_build.is_flag_supported(&flag).unwrap_or(false) {
        emit_warning(format!("Assembler does not support flag: {flag}"));
        return None;
    }
    emit_warning(format!("Using assembler flag: {flag}"));
    Some(flag)
}

/// Version reported by a GCC-like compiler, if determinable. Prefers `-dumpfullversion`
/// (GCC 7+); `-dumpversion` may report only the major version.
fn gcc_version(compiler: &cc::Tool) -> Option<String> {
    for flag in ["-dumpfullversion", "-dumpversion"] {
        let result = execute_command(compiler.path().as_os_str(), &[flag.as_ref()]);
        if result.status {
            let version = result.stdout.trim();
            if !version.is_empty() {
                return Some(version.to_string());
            }
        }
    }
    None
}

/// GCC bug 95189 (`memcmp` wrongly folded like `strcmp`) was introduced in GCC 9 and fixed
/// in the 9.4 and 10.2 releases; GCC 11+ never contained it.
/// See: <https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189>
fn gcc_version_may_have_memcmp_bug(version: &str) -> bool {
    let mut parts = version.trim().split('.');
    let major = parts.next().and_then(|v| v.parse::<u64>().ok());
    let minor = parts.next().and_then(|v| v.parse::<u64>().ok());
    match (major, minor) {
        (Some(9), Some(minor)) => minor < 4,
        (Some(10), Some(minor)) => minor < 2,
        // Major-only version strings and unparseable output are conservatively probed.
        (Some(9 | 10), None) | (None, _) => true,
        (Some(_), _) => false,
    }
}

impl crate::Builder for CcBuilder {
    fn check_dependencies(&self) -> Result<(), String> {
        if OutputLibType::Dynamic == self.output_lib_type {
            // https://github.com/rust-lang/cc-rs/issues/594
            return Err("CcBuilder only supports static builds".to_string());
        }

        if target_env() == "ohos" {
            return Err("OpenHarmony targets must be built with CMake.".to_string());
        }

        if Some(true) == env_var_to_bool("CARGO_FEATURE_SSL") {
            return Err("cc_builder for libssl not supported".to_string());
        }

        Ok(())
    }

    fn build(&self) -> Result<(), String> {
        if target_os() == "windows"
            && target_arch() == "aarch64"
            && target_is_msvc()
            && crate::crate_tool_override("CC").is_none()
            && !crate::cc_env_names("CC")
                .iter()
                .any(|key| env::var_os(key).is_some())
        {
            if let Some(clang_cl) = find_clang_cl() {
                set_env_for_target("CC", clang_cl);
            } else {
                emit_warning(
                    "Windows ARM64 (aarch64-pc-windows-msvc) requires clang-cl. \
                     Install the 'C++ Clang Compiler for Windows' component in \
                     Visual Studio Build Tools, or set CC to a working clang-cl. \
                     See User Guide: https://aws.github.io/aws-lc-rs/index.html",
                );
            }
        }

        println!("cargo:root={}", self.out_dir.display());
        let sources = crate::cc_builder::identify_sources();
        self.build_library(sources.as_slice());

        crate::emit_source_library_metadata(
            &self.out_dir,
            self.output_lib_type,
            &self.build_prefix,
        );

        crate::emit_source_build_metadata(&self.manifest_dir, &self.build_prefix);

        Ok(())
    }

    fn name(&self) -> &'static str {
        "CC"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EnvGuard, ENV_MUTEX};

    /// Runs `f` with `CARGO_CFG_TARGET_ENV` forced to `env_val`, restoring the
    /// previous value afterward. Holds the shared env lock so it doesn't race
    /// other env-mutating builder tests.
    fn with_target_env<R>(env_val: &str, f: impl FnOnce() -> R) -> R {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = EnvGuard::new("CARGO_CFG_TARGET_ENV", env_val);
        f()
    }

    #[test]
    fn test_target_is_msvc_matches_msvc_abi_only() {
        assert!(with_target_env("msvc", target_is_msvc));
        assert!(!with_target_env("gnu", target_is_msvc));
        assert!(!with_target_env("musl", target_is_msvc));
        assert!(!with_target_env("", target_is_msvc));
    }

    // GCC bug 95189 affected the 9.0-9.3 and 10.0-10.1 releases; it was fixed in
    // 9.4 and 10.2, and GCC 11+ never contained it.
    #[test]
    fn test_gcc_version_may_have_memcmp_bug() {
        // Affected versions must be probed.
        assert!(gcc_version_may_have_memcmp_bug("9"));
        assert!(gcc_version_may_have_memcmp_bug("9.1.0"));
        assert!(gcc_version_may_have_memcmp_bug("9.2.0"));
        assert!(gcc_version_may_have_memcmp_bug("9.3.1"));
        assert!(gcc_version_may_have_memcmp_bug("10"));
        assert!(gcc_version_may_have_memcmp_bug("10.1.0"));
        // Releases containing the fix are skipped.
        assert!(!gcc_version_may_have_memcmp_bug("9.4.0"));
        assert!(!gcc_version_may_have_memcmp_bug("9.5.0"));
        assert!(!gcc_version_may_have_memcmp_bug("10.2.1"));
        // Unaffected major versions are skipped.
        assert!(!gcc_version_may_have_memcmp_bug("4.8.5"));
        assert!(!gcc_version_may_have_memcmp_bug("8.5.0"));
        assert!(!gcc_version_may_have_memcmp_bug("11.4.0"));
        assert!(!gcc_version_may_have_memcmp_bug("12"));
        assert!(!gcc_version_may_have_memcmp_bug("15.1.0"));
        // Whitespace from command output is tolerated.
        assert!(gcc_version_may_have_memcmp_bug("9.3.0\n"));
        // Undeterminable versions are conservatively probed.
        assert!(gcc_version_may_have_memcmp_bug(""));
        assert!(gcc_version_may_have_memcmp_bug("unknown"));
    }

    // The builder probes must exclude user CFLAGS/CPPFLAGS (#1132, #1211, #1328):
    // every env var variant `cc` consults must be suppressed, and restored on drop.
    #[test]
    fn test_cflags_ignore_guards_suppress_and_restore() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _target_guard = EnvGuard::new("TARGET", "x86_64-unknown-linux-gnu");
        let variants = [
            ("CFLAGS", "-flto=thin"),
            ("CFLAGS_x86_64-unknown-linux-gnu", "-fdash-variant"),
            ("CFLAGS_x86_64_unknown_linux_gnu", "-funderscore-variant"),
            ("HOST_CFLAGS", "-fhost"),
            ("TARGET_CFLAGS", "-ftarget"),
            ("CPPFLAGS", "-O2"),
            ("CPPFLAGS_x86_64-unknown-linux-gnu", "-Draw"),
            ("CPPFLAGS_x86_64_unknown_linux_gnu", "-Dunderscore"),
            ("HOST_CPPFLAGS", "-Dhost"),
            ("TARGET_CPPFLAGS", "-Dtarget"),
        ];
        let _set_guards = variants.map(|(name, value)| EnvGuard::new(name, value));
        {
            let _guards = cflags_ignore_guards();
            for (name, _) in variants {
                assert!(env::var(name).is_err(), "{name} was not suppressed");
            }
        }
        for (name, value) in variants {
            assert_eq!(env::var(name).unwrap(), value, "{name} was not restored");
        }
    }

    // Compiler-independent gating only; the GNU-family gate (#1211) needs a real
    // compiler and is covered by the test below.
    #[test]
    fn test_asm_debug_prefix_map_applies() {
        use std::path::Path;
        let dir = Path::new("/tmp/aws-lc-sys");

        // Release-style profiles on GNU `as` targets.
        assert!(asm_debug_prefix_map_applies("linux", "3", dir));
        assert!(asm_debug_prefix_map_applies("linux", "s", dir));
        assert!(asm_debug_prefix_map_applies("linux", "z", dir));
        assert!(asm_debug_prefix_map_applies("freebsd", "3", dir));
        assert!(asm_debug_prefix_map_applies("netbsd", "3", dir));

        // Debug-style profiles keep full paths.
        for opt_level in ["0", "1", "2"] {
            assert!(!asm_debug_prefix_map_applies("linux", opt_level, dir));
        }

        // Targets that do not use GNU `as`.
        for target_os in ["macos", "windows", "ios", "android"] {
            assert!(!asm_debug_prefix_map_applies(target_os, "3", dir));
        }

        // `-Wa,...` must stay one bare token, so spaced paths are skipped.
        assert!(!asm_debug_prefix_map_applies(
            "linux",
            "3",
            Path::new("/tmp/aws lc sys")
        ));
    }

    /// Host triple for `TARGET`/`HOST`, which `cc` requires but `cargo test` omits.
    fn host_triple() -> Option<String> {
        let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
        let output = std::process::Command::new(rustc).arg("-vV").output().ok()?;
        String::from_utf8(output.stdout)
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("host: ").map(str::to_string))
    }

    /// Env for natively probing `cc_value` with `-flto=thin` in user CFLAGS and
    /// CPPFLAGS, or `None` where that cannot run: `cc` panics on a
    /// `CARGO_CFG_TARGET_OS` contradicting `TARGET`, so only hosts where the flag
    /// applies qualify. Native TARGET/HOST so the probe reflects the compiler, not
    /// a missing sysroot.
    fn native_lto_probe_guards(cc_value: &str) -> Option<(tempfile::TempDir, Vec<EnvGuard>)> {
        let host_os = std::env::consts::OS;
        if !(host_os == "linux" || host_os.ends_with("bsd")) {
            return None;
        }
        let host = host_triple()?;
        let temp_out = tempfile::tempdir().unwrap();
        let guards = vec![
            EnvGuard::new("OUT_DIR", temp_out.path()),
            EnvGuard::new("TARGET", &host),
            EnvGuard::new("HOST", &host),
            EnvGuard::new("CARGO_CFG_TARGET_OS", host_os),
            EnvGuard::new("OPT_LEVEL", "3"),
            EnvGuard::new("CC", cc_value),
            EnvGuard::new("CFLAGS", "-flto=thin"),
            EnvGuard::new("CPPFLAGS", "-flto=thin"),
        ];
        Some((temp_out, guards))
    }

    // Regression test for https://github.com/aws/aws-lc-rs/issues/1211: clang must
    // not receive the GNU-only assembler flag when user CFLAGS/CPPFLAGS enable LTO.
    // Pins end behavior only -- the family gate and the flags-suppressed probe each
    // yield `None` here on their own. linux-clang-lto covers the bug end to end.
    #[test]
    fn test_asm_debug_prefix_map_flag_withheld_from_clang_under_lto() {
        use std::path::Path;

        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let Some(_guards) = native_lto_probe_guards("clang") else {
            return; // host cannot run the probe; the builder-tests CI lane covers it
        };

        assert_eq!(
            asm_debug_prefix_map_flag(Path::new("/tmp/aws-lc-sys")),
            None,
            "clang must not receive the GNU-only -Wa,--debug-prefix-map flag"
        );
    }

    // Positive-path companion to the test above: real GCC keeps the flag under the
    // same user LTO CFLAGS/CPPFLAGS, pinning that clang's `None` comes from gating
    // rather than the helper never returning `Some`. GCC rejects `-flto=thin`, so
    // this also fails if the probe stops suppressing either variable.
    #[test]
    fn test_asm_debug_prefix_map_flag_granted_to_gcc_under_lto() {
        use std::path::Path;

        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let Some(_guards) = native_lto_probe_guards("gcc") else {
            return; // host cannot run the probe; the builder-tests CI lane covers it
        };
        // Skip hosts where `gcc` is absent or a clang shim (e.g. BSDs).
        {
            let _cflags_guards = cflags_ignore_guards();
            match cc::Build::default().try_get_compiler() {
                Ok(compiler) if compiler.is_like_gnu() => {}
                _ => return,
            }
        }

        let manifest_dir = Path::new("/tmp/aws-lc-sys");
        assert_eq!(
            asm_debug_prefix_map_flag(manifest_dir),
            Some(format!(
                "-Wa,--debug-prefix-map={}=",
                manifest_dir.display()
            )),
            "GCC must keep the assembler flag when user CFLAGS/CPPFLAGS enable LTO"
        );
    }

    // Guards #1205 and #1328: an optimization flag in ANY CFLAGS/CPPFLAGS variant
    // cc reads (including the raw-triple spelling, settable via setenv) can override
    // jitterentropy's required -O0, so every variant must be filtered.
    #[test]
    fn test_jitter_entropy_cflags_guards_filter_every_cc_variant() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _target_guard = EnvGuard::new("TARGET", "thumbv8m.main-none-eabi");
        let variants = [
            ("CFLAGS_thumbv8m.main-none-eabi", "-O3 -fraw"),
            ("CFLAGS_thumbv8m.main_none_eabi", "-O2 -flegacy"),
            ("CFLAGS_thumbv8m_main_none_eabi", "-Oz -fcurrent"),
            ("HOST_CFLAGS", "-Ofast -fhost"),
            ("TARGET_CFLAGS", "-Os -ftarget"),
            ("CFLAGS", "-O1 -fbase"),
            ("CPPFLAGS_thumbv8m.main-none-eabi", "-O3 -Draw"),
            ("CPPFLAGS_thumbv8m.main_none_eabi", "-O2 -Dlegacy"),
            ("CPPFLAGS_thumbv8m_main_none_eabi", "-Oz -Dcurrent"),
            ("HOST_CPPFLAGS", "-Ofast -Dhost"),
            ("TARGET_CPPFLAGS", "-Os -Dtarget"),
            ("CPPFLAGS", "-O1 -D_FORTIFY_SOURCE=2"),
        ];
        let _set_guards = variants.map(|(name, value)| EnvGuard::new(name, value));
        {
            let _guards = CcBuilder::jitter_entropy_cflags_guards(false);
            for (name, _) in variants {
                let value = env::var(name).unwrap();
                assert!(
                    !value
                        .split_whitespace()
                        .any(|f| f.starts_with("-O") && f != "-O0"),
                    "{name} still carries an optimization flag: {value}"
                );
                assert!(
                    value.split_whitespace().any(|f| f == "-O0"),
                    "{name} must force -O0: {value}"
                );
                assert!(
                    value.split_whitespace().last() == Some("-U_FORTIFY_SOURCE"),
                    "{name} must undefine fortification last: {value}"
                );
            }
            // Non-optimization flags are preserved.
            assert!(env::var("CFLAGS_thumbv8m.main-none-eabi")
                .unwrap()
                .contains("-fraw"));
            assert!(env::var("CPPFLAGS_thumbv8m.main-none-eabi")
                .unwrap()
                .contains("-Draw"));
        }
        for (name, value) in variants {
            assert_eq!(env::var(name).unwrap(), value, "{name} was not restored");
        }
    }

    #[test]
    fn test_cflags_accumulate_unless_explicitly_overridden() {
        fn markers(tool: &cc::Tool) -> Vec<&str> {
            tool.args()
                .iter()
                .filter_map(|arg| arg.to_str()?.strip_prefix("-DAWSLC_TEST_CFLAGS_"))
                .collect()
        }

        let _lock = ENV_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(host) = host_triple() else {
            return;
        };
        let out = tempfile::tempdir().unwrap();
        let _host = EnvGuard::new("HOST", &host);
        let _target = EnvGuard::new("TARGET", &host);
        let _crate = EnvGuard::new("CARGO_PKG_NAME", "aws-lc-sys");
        let _cppflags: Vec<_> = target_env_names("CPPFLAGS")
            .iter()
            .map(|name| EnvGuard::remove(name))
            .collect();
        let _prefixed: Vec<_> = ["CFLAGS", "HOST_CFLAGS", "TARGET_CFLAGS"]
            .into_iter()
            .flat_map(|name| target_env_names(&format!("AWS_LC_SYS_{name}")))
            .map(|name| EnvGuard::remove(&name))
            .collect();
        let _base = EnvGuard::new("CFLAGS", "-DAWSLC_TEST_CFLAGS_BASE");
        let _native = EnvGuard::new("HOST_CFLAGS", "-DAWSLC_TEST_CFLAGS_HOST");
        let _cross = EnvGuard::new("TARGET_CFLAGS", "-DAWSLC_TEST_CFLAGS_TARGET");
        let _normalized = EnvGuard::new(
            &format!("CFLAGS_{}", host.replace(['-', '.'], "_")),
            "-DAWSLC_TEST_CFLAGS_NORMALIZED",
        );
        let _raw = EnvGuard::new(&format!("CFLAGS_{host}"), "-DAWSLC_TEST_CFLAGS_RAW");
        let compiler = || {
            cc::Build::new()
                .out_dir(out.path())
                .opt_level(0)
                .debug(false)
                .try_get_compiler()
        };

        // Without an override, cc accumulates every variant it reads.
        crate::export_crate_overrides();
        let Ok(tool) = compiler() else {
            return; // No native compiler available.
        };
        assert_eq!(markers(&tool), ["BASE", "HOST", "NORMALIZED", "RAW"]);

        // An override replaces them all; the guards above restore the variants.
        for (value, expected) in [
            ("-DAWSLC_TEST_CFLAGS_OVERRIDE", &["OVERRIDE"][..]),
            ("", &[]),
        ] {
            let _prefixed = EnvGuard::new("AWS_LC_SYS_CFLAGS", value);
            crate::export_crate_overrides();
            assert_eq!(markers(&compiler().unwrap()), expected);
        }
    }

    // Guards #1252, #1064 and #1328: user CFLAGS/CPPFLAGS optimization must not
    // reach the jitter compile. GNU-mode compilers only, since `__OPTIMIZE__` is
    // GNU/clang-only. The CPPFLAGS case explicitly removes every CFLAGS variant.
    #[test]
    fn test_jitter_entropy_compiles_unoptimized_despite_user_env_flags() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let Some(host) = host_triple() else {
            return;
        };
        let parts: Vec<&str> = host.split('-').collect();
        let target_env = ["msvc", "gnu", "musl"]
            .into_iter()
            .find(|env| host.ends_with(env))
            .unwrap_or("");
        let target_u = host.replace(['-', '.'], "_");

        for flag_family in ["CFLAGS", "CPPFLAGS"] {
            let temp_out = tempfile::tempdir().unwrap();
            let manifest_dir = tempfile::tempdir().unwrap();
            let target_flag = format!("{flag_family}_{target_u}");
            let mut guards = vec![
                EnvGuard::new("OUT_DIR", temp_out.path()),
                EnvGuard::new("TARGET", &host),
                EnvGuard::new("HOST", &host),
                EnvGuard::new("CARGO_CFG_TARGET_OS", std::env::consts::OS),
                EnvGuard::new("CARGO_CFG_TARGET_ARCH", std::env::consts::ARCH),
                EnvGuard::new("CARGO_CFG_TARGET_VENDOR", parts[1]),
                EnvGuard::new("CARGO_CFG_TARGET_ENV", target_env),
                EnvGuard::new("OPT_LEVEL", "0"),
                EnvGuard::new("DEBUG", "false"),
            ];
            if flag_family == "CPPFLAGS" {
                guards.extend(
                    target_env_names("CFLAGS")
                        .iter()
                        .map(|name| EnvGuard::remove(name)),
                );
            }
            guards.push(EnvGuard::new(flag_family, "-O2"));
            guards.push(EnvGuard::new(&target_flag, "-O2"));
            {
                let _cflags_guards = cflags_ignore_guards();
                match cc::Build::new().try_get_compiler() {
                    Ok(compiler) if !compiler_is_cl_like(&compiler) => {}
                    _ => return,
                }
            }

            let header_dir = manifest_dir
                .path()
                .join("generated-include")
                .join("openssl");
            std::fs::create_dir_all(&header_dir).unwrap();
            std::fs::write(header_dir.join("boringssl_prefix_symbols.h"), "").unwrap();
            let source = manifest_dir.path().join("jitter_opt_check.c");
            std::fs::write(
                &source,
                "#ifdef __OPTIMIZE__\n#error \"jitterentropy compiled with optimizations\"\n#endif\nint jitter_opt_check(void) { return 0; }\n",
            )
            .unwrap();

            let builder = CcBuilder::new(
                manifest_dir.path().to_path_buf(),
                temp_out.path().to_path_buf(),
                None,
                OutputLibType::Static,
            );
            let result = builder.compile_jitter_entropy(false, &[source]);
            assert_eq!(
                env::var(flag_family).unwrap(),
                "-O2",
                "{flag_family} must be restored"
            );
            let objects = result.unwrap_or_else(|e| {
                panic!("user {flag_family} optimization reached the jitterentropy compile: {e}")
            });
            assert_eq!(objects.len(), 1);
        }
    }

    // `AWS_LC_SYS_CC` must reach the main library build, not only jitterentropy's
    // separate `cc::Build`. The override is a symlink to the default compiler named
    // `cc` (the macOS xcrun shim dispatches on its name), so it still works but has
    // a distinct path. Only cc releases that cache env reads per `Build` (e.g.
    // 1.2.41, 1.6.0) can detect a late export.
    #[cfg(unix)]
    #[test]
    fn test_crate_cc_reaches_main_builder() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let Some(host) = host_triple() else {
            return;
        };
        let parts: Vec<&str> = host.split('-').collect();
        let target_env = ["gnu", "musl"]
            .into_iter()
            .find(|env| host.ends_with(env))
            .unwrap_or("");
        let temp_out = tempfile::tempdir().unwrap();
        let manifest_dir = tempfile::tempdir().unwrap();
        let target_u = host.to_lowercase().replace('-', "_");
        let mut guards = vec![
            EnvGuard::new("OUT_DIR", temp_out.path()),
            EnvGuard::new("TARGET", &host),
            EnvGuard::new("HOST", &host),
            EnvGuard::new("CARGO_PKG_NAME", "aws-lc-sys"),
            EnvGuard::new("CARGO_CFG_TARGET_OS", std::env::consts::OS),
            EnvGuard::new("CARGO_CFG_TARGET_ARCH", std::env::consts::ARCH),
            EnvGuard::new("CARGO_CFG_TARGET_VENDOR", parts[1]),
            EnvGuard::new("CARGO_CFG_TARGET_ENV", target_env),
            EnvGuard::new("OPT_LEVEL", "0"),
            EnvGuard::new("DEBUG", "false"),
        ];
        // Isolate both cc-rs and crate-specific compiler overrides and clear
        // ambient CFLAGS so they cannot interfere with the compiler probes.
        for name in ["CC", "HOST_CC", "CXX", "HOST_CXX", "CFLAGS", "HOST_CFLAGS"] {
            for prefix in ["", "AWS_LC_SYS_"] {
                let name = format!("{prefix}{name}");
                for key in [
                    name.clone(),
                    format!("{name}_{host}"),
                    format!("{name}_{target_u}"),
                ] {
                    guards.push(EnvGuard::remove(&key));
                }
            }
        }
        let Ok(default_cc) = cc::Build::new().try_get_compiler() else {
            return;
        };
        let Some(default_cc_path) = env::var_os("PATH").and_then(|path| {
            env::split_paths(&path)
                .map(|dir| dir.join(default_cc.path()))
                .find(|candidate| candidate.is_file())
        }) else {
            return;
        };
        let crate_cc = manifest_dir.path().join("cc");
        std::os::unix::fs::symlink(default_cc_path, &crate_cc).unwrap();
        // `prepare_builder` runs compiler-feature probes against this
        // synthetic manifest; a missing probe source now fails closed
        // (it indicates a broken checkout in real builds), so provide
        // trivial probe sources for every feature check it may run.
        let probe_dir = manifest_dir
            .path()
            .join("aws-lc/tests/compiler_features_tests");
        std::fs::create_dir_all(&probe_dir).unwrap();
        for probe in [
            "c11.c",
            "stdalign_check.c",
            "builtin_swap_check.c",
            "neon_sha3_check.c",
            "linux_random_h.c",
        ] {
            std::fs::write(probe_dir.join(probe), "int aws_lc_sys_test_probe;\n").unwrap();
        }
        let _host_cc = EnvGuard::new("HOST_CC", "not-the-selected-compiler");
        let _target_cc = EnvGuard::new(&format!("CC_{target_u}"), &crate_cc);
        // A fresh build per case: cc versions differ in which env reads clones cache.
        let compiler = || {
            CcBuilder::new(
                manifest_dir.path().to_path_buf(),
                temp_out.path().to_path_buf(),
                None,
                OutputLibType::Static,
            )
            .prepare_builder()
            .get_compiler()
        };
        assert_eq!(
            compiler().path(),
            crate_cc,
            "the normalized target-specific compiler must beat HOST_CC"
        );

        let _raw_cc = EnvGuard::new(&format!("CC_{host}"), "not-the-selected-compiler");
        let _crate_cc_guard = EnvGuard::new("AWS_LC_SYS_CC", &crate_cc);
        assert_eq!(
            compiler().path(),
            crate_cc,
            "the crate override must beat even the literal target spelling"
        );
    }

    // Supported cc releases replace both `-` and `.` in `target_envs`; a dotted
    // triple pins that we also cover the legacy dash-only spelling.
    #[test]
    fn test_cc_env_flags_names_match_cc_target_envs() {
        let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _target_guard = EnvGuard::new("TARGET", "thumbv8m.main-none-eabi");
        let names = cc_env_flags_names();
        assert_eq!(
            names,
            vec![
                "CFLAGS_thumbv8m.main-none-eabi",
                "CFLAGS_thumbv8m.main_none_eabi",
                "CFLAGS_thumbv8m_main_none_eabi",
                "HOST_CFLAGS",
                "TARGET_CFLAGS",
                "CFLAGS",
                "CPPFLAGS_thumbv8m.main-none-eabi",
                "CPPFLAGS_thumbv8m.main_none_eabi",
                "CPPFLAGS_thumbv8m_main_none_eabi",
                "HOST_CPPFLAGS",
                "TARGET_CPPFLAGS",
                "CPPFLAGS",
            ]
        );
    }

    // Guards https://github.com/aws/aws-lc-rs/issues/1146: in cl driver mode
    // the GNU-only `--param ssp-buffer-size=4` pair (rejected by `clang-cl`)
    // must never be selected.
    #[test]
    fn test_jitter_entropy_flags_cl_dialect_omit_gnu_only() {
        let cl = CcBuilder::jitter_entropy_dialect_flags(true);
        assert!(
            !cl.contains(&"--param") && !cl.contains(&"ssp-buffer-size=4"),
            "cl-mode jitter flags must not contain the GNU-only ssp-buffer-size pair: {cl:?}"
        );
        assert!(cl.contains(&"-Od"), "expected cl-style -Od: {cl:?}");
    }

    // Guards the inverse of #1146: in GNU driver mode (e.g. plain `clang`, even
    // on a windows-msvc target) the cl-only `-Od`/`-W4` flags must not be
    // selected and the GNU hardening flags must be preserved.
    #[test]
    fn test_jitter_entropy_gnu_dialect_keeps_hardening_flags() {
        let gnu = CcBuilder::jitter_entropy_dialect_flags(false);
        assert!(gnu.contains(&"--param"));
        assert!(gnu.contains(&"ssp-buffer-size=4"));
        assert!(
            !gnu.contains(&"-Od"),
            "GNU dialect must not use cl-style -Od: {gnu:?}"
        );
        // jitterentropy must always be built unoptimized.
        assert!(gnu.contains(&"-O0"), "expected -O0: {gnu:?}");
    }

    // Driver mode is selected by the compiler program name (argv[0]); this is
    // the robust fallback when `cc`'s family probe misfires. `clang-cl`/`cl`
    // are cl mode; plain `clang`/`gcc` are not -- guarding both #1146 and its
    // inverse (plain clang on a windows-msvc target).
    #[test]
    fn test_program_name_is_cl_driver() {
        use crate::program_name_is_cl_driver;
        use std::path::Path;
        for cl in ["clang-cl", "clang-cl.exe", "CLANG-CL.EXE", "cl", "cl.exe"] {
            assert!(
                program_name_is_cl_driver(Path::new(cl)),
                "{cl} should be detected as cl driver mode"
            );
        }
        for gnu in ["clang", "clang.exe", "clang-18", "gcc", "cc"] {
            assert!(
                !program_name_is_cl_driver(Path::new(gnu)),
                "{gnu} should not be detected as cl driver mode"
            );
        }
    }

    #[test]
    fn test_small_c_build_options() {
        assert_eq!(
            CcBuilder::small_c_build_options(),
            [BuildOption::DEFINE(
                "OPENSSL_SMALL".to_string(),
                "1".to_string()
            )]
        );
    }

    #[test]
    fn test_should_define_ndebug() {
        // Cargo's dev profile (like a CMake Debug build) keeps assertions.
        assert!(!should_define_ndebug("0"));
        // Every optimized profile matches CMake Release/RelWithDebInfo.
        for opt_level in ["1", "2", "3", "s", "z"] {
            assert!(
                should_define_ndebug(opt_level),
                "opt-level {opt_level} should define NDEBUG"
            );
        }
    }

    #[test]
    fn test_newest_mtime_under() {
        use std::path::PathBuf;
        let base = std::env::temp_dir().join(format!(
            "aws-lc-sys-newest-mtime-test-{}",
            std::process::id()
        ));
        let nested = base.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        assert_eq!(newest_mtime_under(&[base.clone()]), None);

        std::fs::write(nested.join("a.h"), b"x").unwrap();
        let first = newest_mtime_under(&[base.clone()]).expect("expected an mtime");

        // A later write in a sibling directory must win the maximum.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(base.join("b.c"), b"y").unwrap();
        let second = newest_mtime_under(&[base.clone()]).expect("expected an mtime");
        assert!(second >= first);

        // Missing roots are skipped, not fatal.
        assert_eq!(
            newest_mtime_under(&[PathBuf::from("/nonexistent-aws-lc-sys-test")]),
            None
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_input_fingerprint_detects_content_and_survives_symlink_cycle() {
        let base = std::env::temp_dir().join(format!(
            "aws-lc-sys-fingerprint-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("sub/a.c"), b"one").unwrap();
        let first = input_fingerprint_under(&[base.clone()]).expect("fingerprint");
        // Same size, preserved mtime trick: content change alone must
        // change the fingerprint (mtime-only checks miss this).
        std::fs::write(base.join("sub/a.c"), b"two").unwrap();
        let second = input_fingerprint_under(&[base.clone()]).expect("fingerprint");
        assert_ne!(first, second);
        // Symlink cycle: fingerprint fails closed (None), newest_mtime
        // walk terminates instead of looping forever.
        std::os::unix::fs::symlink(&base, base.join("sub/loop")).unwrap();
        assert_eq!(input_fingerprint_under(&[base.clone()]), None);
        let _ = newest_mtime_under(&[base.clone()]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn test_build_stamp_changes_with_cflags() {
        let _lock = ENV_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _target = EnvGuard::new("TARGET", "x86_64-unknown-linux-gnu");
        let _opt = EnvGuard::new("OPT_LEVEL", "3");
        // `build_stamp` transitively reads these via `is_small` /
        // `should_build_jitter_entropy`; Cargo sets them for build
        // scripts, but the builder-test harness must provide them.
        let _arch = EnvGuard::new("CARGO_CFG_TARGET_ARCH", "x86_64");
        let _os = EnvGuard::new("CARGO_CFG_TARGET_OS", "linux");
        let _vendor = EnvGuard::new("CARGO_CFG_TARGET_VENDOR", "unknown");
        let _env = EnvGuard::new("CARGO_CFG_TARGET_ENV", "gnu");
        let _pkg = EnvGuard::new("CARGO_PKG_NAME", "aws-lc-sys");
        let builder = CcBuilder::new(
            std::env::temp_dir(),
            std::env::temp_dir(),
            Some("aws_lc_test".to_string()),
            OutputLibType::Static,
        );
        let before = builder.build_stamp("aws_lc_test_crypto");
        {
            let _cflags = EnvGuard::new("CFLAGS", "-DSOME_FLAG=1");
            assert_ne!(
                builder.build_stamp("aws_lc_test_crypto"),
                before,
                "a CFLAGS change must invalidate the stamp"
            );
        }
        assert_eq!(
            builder.build_stamp("aws_lc_test_crypto"),
            before,
            "stamp must be stable when no relevant input changes"
        );
        assert_ne!(
            builder.build_stamp("aws_lc_test_other"),
            before,
            "a different library name must change the stamp"
        );
    }

    #[test]
    fn test_small_nasm_build_options() {
        assert_eq!(
            CcBuilder::small_nasm_build_options(),
            [
                BuildOption::DEFINE("OPENSSL_SMALL".to_string(), "1".to_string()),
                BuildOption::DEFINE(
                    "MY_ASSEMBLER_IS_TOO_OLD_FOR_512AVX".to_string(),
                    "1".to_string(),
                ),
            ]
        );
    }
}
