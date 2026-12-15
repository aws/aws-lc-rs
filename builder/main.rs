// Copyright (c) 2022, Google Inc.
// SPDX-License-Identifier: ISC
// Modifications copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#![allow(clippy::ref_option)]
// Clippy can only be run on nightly toolchain
#![cfg_attr(clippy, feature(custom_inner_attributes))]
#![cfg_attr(clippy, clippy::msrv = "1.71")]

use std::ffi::{OsStr, OsString};
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::{env, fmt};

use binding_names::{
    declares_private_seed, default_impls_with_invalid_zero_fields, fix_va_list_args,
    strip_binding_link_prefixes,
};
use cc_builder::CcBuilder;
use cmake_builder::CmakeBuilder;
use system_library::SystemLib;

// These should generally match those found in aws-lc/include/openssl/opensslconf.h
const OSSL_CONF_DEFINES: &[&str] = &[
    "OPENSSL_NO_ASYNC",
    "OPENSSL_NO_BF",
    "OPENSSL_NO_BLAKE2",
    "OPENSSL_NO_BUF_FREELISTS",
    "OPENSSL_NO_CAMELLIA",
    "OPENSSL_NO_CAPIENG",
    "OPENSSL_NO_CAST",
    "OPENSSL_NO_CMS",
    "OPENSSL_NO_COMP",
    "OPENSSL_NO_CRYPTO_MDEBUG",
    "OPENSSL_NO_CT",
    "OPENSSL_NO_DANE",
    "OPENSSL_NO_DEPRECATED",
    "OPENSSL_NO_DGRAM",
    "OPENSSL_NO_DYNAMIC_ENGINE",
    "OPENSSL_NO_EC_NISTP_64_GCC_128",
    "OPENSSL_NO_EC2M",
    "OPENSSL_NO_EGD",
    "OPENSSL_NO_ENGINE",
    "OPENSSL_NO_GMP",
    "OPENSSL_NO_GOST",
    "OPENSSL_NO_HEARTBEATS",
    "OPENSSL_NO_HW",
    "OPENSSL_NO_IDEA",
    "OPENSSL_NO_JPAKE",
    "OPENSSL_NO_KRB5",
    "OPENSSL_NO_MD2",
    "OPENSSL_NO_MDC2",
    "OPENSSL_NO_OCB",
    "OPENSSL_NO_RC2",
    "OPENSSL_NO_RC5",
    "OPENSSL_NO_RFC3779",
    "OPENSSL_NO_RIPEMD",
    "OPENSSL_NO_RMD160",
    "OPENSSL_NO_SCTP",
    "OPENSSL_NO_SEED",
    "OPENSSL_NO_SM2",
    "OPENSSL_NO_SM3",
    "OPENSSL_NO_SM4",
    "OPENSSL_NO_SRP",
    "OPENSSL_NO_SSL_TRACE",
    "OPENSSL_NO_SSL2",
    "OPENSSL_NO_SSL3",
    "OPENSSL_NO_SSL3_METHOD",
    "OPENSSL_NO_STATIC_ENGINE",
    "OPENSSL_NO_STORE",
    "OPENSSL_NO_TS",
    "OPENSSL_NO_WHIRLPOOL",
];

mod binding_names;
mod cc_builder;
mod cmake_builder;
mod fips_probe;
mod nasm_builder;
#[cfg(any(feature = "bindgen", feature = "fips"))]
mod sys_bindgen;
mod system_detect;
mod system_library;

/// Reentrant, process-wide lock serializing environment mutation.
///
/// `EnvGuard`s are routinely nested on one thread (e.g. the vector returned
/// by `cflags_ignore_guards`), so a plain `Mutex` would deadlock. This
/// counting lock lets the holding thread re-acquire while other threads
/// block until the outermost guard is dropped. It replaces the previous
/// unlocked `env::set_var`/`remove_var` mutation in production paths,
/// which was formally a data race against concurrent readers.
struct EnvLockState {
    holder: Option<std::thread::ThreadId>,
    count: u32,
}

static ENV_LOCK_STATE: std::sync::Mutex<EnvLockState> = std::sync::Mutex::new(EnvLockState {
    holder: None,
    count: 0,
});
static ENV_LOCK_CVAR: std::sync::Condvar = std::sync::Condvar::new();

struct EnvLockToken {
    owner: std::thread::ThreadId,
}

pub(crate) fn acquire_env_lock() -> EnvLockToken {
    let owner = std::thread::current().id();
    let mut state = ENV_LOCK_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while state.holder.is_some() && state.holder != Some(owner) {
        state = ENV_LOCK_CVAR
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    state.holder = Some(owner);
    state.count = state.count.saturating_add(1);
    EnvLockToken { owner }
}

impl Drop for EnvLockToken {
    fn drop(&mut self) {
        let mut state = ENV_LOCK_STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.holder == Some(self.owner) {
            state.count = state.count.saturating_sub(1);
            if state.count == 0 {
                state.holder = None;
                ENV_LOCK_CVAR.notify_all();
            }
        }
    }
}

pub(crate) struct EnvGuard {
    key: String,
    // `OsString`, not `String`: a non-UTF8 original value (legal on Unix,
    // e.g. a Latin-1 `CFLAGS`) must be restored byte-for-byte on drop,
    // not recorded as "was unset" and deleted.
    original_value: Option<std::ffi::OsString>,
    // Held until after `Drop` restores the original value: fields drop
    // after `Drop::drop` runs, so restoration happens under the lock.
    #[allow(dead_code)]
    _lock: EnvLockToken,
}

impl EnvGuard {
    fn new<T: AsRef<OsStr>>(key: &str, new_value: T) -> Self {
        let _lock = acquire_env_lock();
        let original_value = env::var_os(key);
        env::set_var(key, new_value);
        Self {
            key: key.to_string(),
            original_value,
            _lock,
        }
    }

    fn remove(key: &str) -> Self {
        let _lock = acquire_env_lock();
        let original_value = env::var_os(key);
        env::remove_var(key);
        Self {
            key: key.to_string(),
            original_value,
            _lock,
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        if let Some(ref value) = self.original_value {
            env::set_var(&self.key, value);
        } else {
            env::remove_var(&self.key);
        }
    }
}

/// Single process-wide lock serializing all tests that mutate env vars. Every
/// builder test module must share this one; a per-module mutex lets tests race
/// across modules and observe each other's partially-restored env state.
#[cfg(test)]
pub(crate) static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn is_fips_build() -> bool {
    is_fips_crate() || cfg!(feature = "fips")
}

pub(crate) fn is_fips_crate() -> bool {
    crate_name().contains("fips")
}

fn is_all_bindings() -> bool {
    is_fips_crate() || env::var("CARGO_FEATURE_ALL_BINDINGS").is_ok()
}

fn is_prebuilt_nasm() -> bool {
    !is_fips_build() && env::var("CARGO_FEATURE_PREBUILT_NASM").is_ok()
}

fn is_disable_prebuilt_nasm() -> bool {
    is_fips_build() || env::var("CARGO_FEATURE_DISABLE_PREBUILT_NASM").is_ok()
}

/// Whether the `unstable` feature (forwarded from aws-lc-rs) is enabled.
pub(crate) fn is_unstable() -> bool {
    env::var("CARGO_FEATURE_UNSTABLE").is_ok()
}

pub(crate) fn get_aws_lc_include_path(manifest_dir: &Path) -> PathBuf {
    manifest_dir.join("aws-lc").join("include")
}

pub(crate) fn get_rust_include_path(manifest_dir: &Path) -> PathBuf {
    manifest_dir.join("include")
}

pub(crate) fn get_generated_include_path(manifest_dir: &Path) -> PathBuf {
    manifest_dir.join("generated-include")
}

pub(crate) fn get_env_includes_path() -> Option<Vec<PathBuf>> {
    unsafe { (*std::ptr::addr_of!(SYS_INCLUDES)).clone() }
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputLib {
    Crypto,
    Ssl,
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputLibType {
    Static,
    Dynamic,
}

fn cargo_env<N: AsRef<str>>(name: N) -> String {
    let name = name.as_ref();
    env::var(name).unwrap_or_else(|_| panic!("missing env var {name:?}"))
}

fn env_name_for_target<K: AsRef<OsStr>>(env_var: K) -> String {
    let target = target().to_lowercase();
    let target = target.replace('-', "_");
    format!("{}_{target}", env_var.as_ref().to_string_lossy())
}

// "CFLAGS" =>
// "SYS_CFLAGS_aarch64_unknown_linux_gnu" OR "SYS_CFLAGS"
//    OR "CFLAGS_aarch64_unknown_linux_gnu" OR "CFLAGS"
fn optional_env_optional_crate_target<N: AsRef<str>>(name: N) -> Option<String> {
    let name = name.as_ref();
    optional_env_crate_target(name).or(optional_env_target(name))
}

// "EFFECTIVE_TARGET" => "SYS_EFFECTIVE_TARGET_aarch64_unknown_linux_gnu" + "SYS_EFFECTIVE_TARGET"
fn optional_env_crate_target<N: AsRef<str>>(name: N) -> Option<String> {
    let name = name.as_ref();
    let crate_name = crate_name().to_uppercase().replace('-', "_");
    let name_for_crate = format!("{crate_name}_{name}");
    let name_for_crate_target = env_name_for_target(&name_for_crate);
    optional_env(name_for_crate_target).or(optional_env(name_for_crate))
}

pub(crate) fn optional_env_target<N: AsRef<str>>(name: N) -> Option<String> {
    let name_for_target = env_name_for_target(name.as_ref());
    optional_env(name_for_target).or(optional_env(name))
}

fn optional_env<N: AsRef<str>>(name: N) -> Option<String> {
    let name = name.as_ref();
    println!("cargo:rerun-if-env-changed={name}");
    match env::var(name) {
        Ok(value) => {
            emit_warning(format!("Environment Variable found '{name}': '{value}'"));
            Some(value)
        }
        Err(env::VarError::NotUnicode(value)) => {
            // Non-UTF8 values cannot be represented in the `String`-typed
            // configuration this build script consumes. Never silently
            // treat one as unset without a trace: warn (with a lossy
            // rendering) so a misconfigured `AWS_LC_SYS_SYSTEM_DIR` etc.
            // is diagnosable, then fall back to unset.
            emit_warning(format!(
                "Environment variable '{name}' is set but not valid UTF-8 ({:?}); ignoring it.",
                value.to_string_lossy()
            ));
            None
        }
        Err(env::VarError::NotPresent) => None,
    }
}

fn set_env_for_target<K, V>(env_var: K, value: V)
where
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let env_var = env_name_for_target(env_var);
    let _lock = acquire_env_lock();
    #[allow(unused_unsafe)]
    unsafe {
        env::set_var(&env_var, &value);
    }
    emit_warning(format!(
        "Setting {env_var}: {}",
        value.as_ref().to_string_lossy()
    ));
}

fn set_env<K, V>(env_var: K, value: V)
where
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let _lock = acquire_env_lock();
    #[allow(unused_unsafe)]
    unsafe {
        env::set_var(&env_var, &value);
    }
    emit_warning(format!(
        "Setting {}: {}",
        env_var.as_ref().to_string_lossy(),
        value.as_ref().to_string_lossy()
    ));
}

fn env_var_to_bool(name: &str) -> Option<bool> {
    if let Some(value) = optional_env(name) {
        return parse_to_bool_named(name, &value);
    }
    None
}

pub(crate) fn env_crate_var_to_bool(name: &str) -> Option<bool> {
    if let Some(value) = optional_env_crate_target(name) {
        return parse_to_bool_named(&crate_env_var_name(name), &value);
    }
    None
}

#[allow(dead_code)] // exercised directly by unit tests; production callers use the named form
fn parse_to_bool(env_var_value: &str) -> Option<bool> {
    parse_to_bool_named("<boolean env var>", env_var_value)
}

/// Like [`parse_to_bool`], but names the variable in the failure message.
///
/// Exact-match parsing: only `0`/`false`/`f`/`no`/`n`/`off` (false) and
/// `1`-`9`/`true`/`t`/`yes`/`y`/`on` (true), case-insensitive, are
/// accepted — all values with established meaning keep it, but prefix
/// typos such as `flase`, `treu`, `2junk`, or `yesplease` now fail the
/// build instead of silently meaning false/true downstream
/// (`unwrap_or(false)` at the call sites). Empty or whitespace-only
/// values mean "unset".
fn parse_to_bool_named(name: &str, env_var_value: &str) -> Option<bool> {
    let env_var_value = env_var_value.trim().to_lowercase();
    if env_var_value.is_empty() {
        return None;
    }
    let parsed = match env_var_value.as_str() {
        "0" | "false" | "f" | "no" | "n" | "off" => Some(false),
        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "true" | "t" | "yes" | "y" | "on" => {
            Some(true)
        }
        _ => None,
    };
    match parsed {
        Some(value) => {
            emit_warning(format!("Value: {env_var_value} is {value}."));
            Some(value)
        }
        None => panic!(
            "Invalid boolean value for {name}: {env_var_value:?}. \
             Expected one of 0/1, true/false, yes/no, on/off, y/n, t/f \
             (case-insensitive), or leave the variable unset."
        ),
    }
}

impl Default for OutputLibType {
    fn default() -> Self {
        if let Some(stc_lib) = is_static_library() {
            if stc_lib {
                OutputLibType::Static
            } else {
                OutputLibType::Dynamic
            }
        } else if !is_fips_build()
            || (is_fips_build()
                && (target_os() == "linux" || target_os().ends_with("bsd"))
                && (target_arch() == "x86_64" || target_arch() == "aarch64"))
        {
            OutputLibType::Static
        } else {
            OutputLibType::Dynamic
        }
    }
}

impl OutputLibType {
    fn rust_lib_type(&self) -> &str {
        match self {
            OutputLibType::Static => "static",
            OutputLibType::Dynamic => "dylib",
        }
    }

    /// Returns the `kind` portion of a `cargo:rustc-link-lib=<kind>=<name>`
    /// directive, including the `+whole-archive` modifier when whole-archive
    /// linking has been requested for a static library.
    ///
    /// Whole-archive linking forces the linker to include every object file
    /// from the static archive, which surfaces unresolved symbol references
    /// inside object files that no consumer happens to call. We use it in CI
    /// to catch missing assembly source files in the `cc_builder` source lists.
    fn rust_link_lib_kind(self) -> String {
        if matches!(self, OutputLibType::Static) && is_link_whole_archive() {
            format!("{}:+whole-archive", self.rust_lib_type())
        } else {
            self.rust_lib_type().to_string()
        }
    }

    fn opposite(self) -> Self {
        match self {
            Self::Static => Self::Dynamic,
            Self::Dynamic => Self::Static,
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Dynamic => "dynamic",
        }
    }

    /// Returns the platform-specific filename for a library named `name`.
    ///
    /// On MSVC a static archive and a DLL import library are both `{name}.lib`,
    /// so both linkages return the same name; `system_library::probe_lib`
    /// disambiguates them via a sibling `../bin/{name}.dll`.
    fn library_filename(self, name: &str) -> String {
        match (target_os().as_str(), target_env().as_str(), self) {
            ("windows", "msvc", _) => format!("{name}.lib"),
            ("windows", _, Self::Dynamic) => format!("lib{name}.dll.a"),
            ("macos" | "ios" | "tvos" | "watchos" | "visionos", _, Self::Dynamic) => {
                format!("lib{name}.dylib")
            }
            (_, _, Self::Dynamic) => format!("lib{name}.so"),
            (_, _, Self::Static) => format!("lib{name}.a"),
        }
    }
}

impl OutputLib {
    fn libname(self, prefix: &Option<String>) -> String {
        let name = match self {
            OutputLib::Crypto => "crypto",
            OutputLib::Ssl => "ssl",
        };
        if let Some(prefix) = prefix {
            format!("{prefix}_{name}")
        } else {
            name.to_string()
        }
    }
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn prefix_string() -> String {
    format!(
        "aws_lc{}_{}",
        if is_fips_crate() { "_fips" } else { "" },
        VERSION.to_string().replace('.', "_")
    )
}

fn target_platform_prefix(name: &str) -> String {
    if is_all_bindings() {
        format!("{}_{}", effective_target().replace('-', "_"), name)
    } else {
        format!("universal_{}", name.replace('-', "_"))
    }
}

pub(crate) struct CommandResult {
    #[allow(dead_code)]
    stderr: Box<str>,
    #[allow(dead_code)]
    stdout: Box<str>,
    spawn_error: Option<Box<str>>,
    exit_code: Option<i32>,
    executed: bool,
    status: bool,
}

/// Returns true if the given flag is an LTO-related compiler flag.
/// Used to filter out LTO flags from checks/builds where they are unnecessary
/// or cause toolchain-specific failures (e.g., Clang on Windows requires
/// `-fuse-ld=lld` for LTO linking).
pub(crate) fn is_lto_flag(flag: &str) -> bool {
    flag.starts_with("-flto")
        || flag == "-ffat-lto-objects"
        || flag == "-fno-fat-lto-objects"
        // MSVC whole-program optimization spellings.
        || flag.starts_with("/GL")
        || flag.starts_with("/LTCG")
}

/// Splits a `CFLAGS`-style string into flag tokens, respecting single and
/// double quotes so a quoted argument containing spaces (e.g.
/// `-DNAME="a b"`) stays one token instead of being mangled by naive
/// whitespace splitting. Quote characters are retained in the tokens so
/// re-joining reproduces an equivalent command line. Backslash escapes
/// the next character inside double quotes only (POSIX shell semantics).
pub(crate) fn split_flag_tokens(value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' => {
                if started {
                    tokens.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            '\'' => {
                started = true;
                current.push(c);
                for inner in chars.by_ref() {
                    current.push(inner);
                    if inner == '\'' {
                        break;
                    }
                }
            }
            '"' => {
                started = true;
                current.push(c);
                while let Some(inner) = chars.next() {
                    current.push(inner);
                    if inner == '\\' {
                        if let Some(next) = chars.next() {
                            current.push(next);
                        }
                    } else if inner == '"' {
                        break;
                    }
                }
            }
            _ => {
                started = true;
                current.push(c);
            }
        }
    }
    if started {
        tokens.push(current);
    }
    tokens
}

/// Returns `ld_library_path` without the entries that resolve inside `native_sysroot`,
/// or `None` if no entry was removed.
fn filter_ld_library_path(ld_library_path: &OsStr, native_sysroot: &Path) -> Option<OsString> {
    let native_sysroot = native_sysroot.canonicalize().ok()?;
    let mut removed = false;
    let kept: Vec<PathBuf> = env::split_paths(ld_library_path)
        .filter(|entry| {
            if entry.as_os_str().is_empty() {
                return true;
            }
            let inside = entry
                .canonicalize()
                .is_ok_and(|entry| entry.starts_with(&native_sysroot));
            removed |= inside;
            !inside
        })
        .collect();
    if !removed {
        return None;
    }
    env::join_paths(kept).ok()
}

/// The Yocto SDK's `cargo` is a wrapper script that exports `LD_LIBRARY_PATH` pointing at
/// the SDK's own glibc. Host executables spawned during the build (e.g., `/bin/sh` run by
/// the SDK's `make` under `CMake`) then load that glibc with the host's dynamic loader and
/// fail with symbol lookup errors. SDK executables don't need these entries since their
/// interpreter is relocated to the SDK's loader.
/// See: <https://github.com/aws/aws-lc-rs/issues/673>
fn yocto_sdk_ld_library_path() -> Option<&'static OsString> {
    static FILTERED: OnceLock<Option<OsString>> = OnceLock::new();
    FILTERED
        .get_or_init(|| {
            let native_sysroot = optional_env("OECORE_NATIVE_SYSROOT")?;
            let ld_library_path = env::var_os("LD_LIBRARY_PATH")?;
            let filtered = filter_ld_library_path(&ld_library_path, Path::new(&native_sysroot))?;
            emit_warning(format!(
                "Yocto SDK detected; removing OECORE_NATIVE_SYSROOT entries from LD_LIBRARY_PATH \
                 for spawned build tools: '{}'",
                filtered.to_string_lossy()
            ));
            Some(filtered)
        })
        .as_ref()
}

const MAX_CMD_OUTPUT_SIZE: usize = 1 << 15;
fn execute_command(executable: &OsStr, args: &[&OsStr]) -> CommandResult {
    let mut command = Command::new(executable);
    command.args(args);
    if let Some(ld_library_path) = yocto_sdk_ld_library_path() {
        command.env("LD_LIBRARY_PATH", ld_library_path);
    }
    match command.output() {
        Ok(result) => {
            let exit_code = result.status.code();
            // Lossy conversion: non-UTF8 diagnostics must survive (as
            // replacement characters) instead of being silently emptied
            // exactly when a failure is hardest to debug. Truncation is
            // marked so callers do not mistake a prefix for full output.
            let truncate_lossy = |bytes: &[u8]| -> Box<str> {
                if bytes.len() > MAX_CMD_OUTPUT_SIZE {
                    let mut text =
                        String::from_utf8_lossy(&bytes[..MAX_CMD_OUTPUT_SIZE]).into_owned();
                    text.push_str("\n...[output truncated]");
                    text.into_boxed_str()
                } else {
                    String::from_utf8_lossy(bytes).into_owned().into_boxed_str()
                }
            };
            let stderr = truncate_lossy(&result.stderr);
            let stdout = truncate_lossy(&result.stdout);
            CommandResult {
                stderr,
                stdout,
                spawn_error: None,
                exit_code,
                executed: true,
                status: result.status.success(),
            }
        }
        Err(err) => CommandResult {
            stderr: String::new().into_boxed_str(),
            stdout: String::new().into_boxed_str(),
            spawn_error: Some(err.to_string().into_boxed_str()),
            exit_code: None,
            executed: false,
            status: false,
        },
    }
}

/// Fails the build if generated bindings contain a manual `Default` impl
/// that zeroes a struct with fields whose zero bit pattern is invalid
/// (`bool`, bare function pointers). See
/// `binding_names::default_impls_with_invalid_zero_fields`.
fn assert_generated_defaults_valid(bindings: &str) {
    let invalid = default_impls_with_invalid_zero_fields(bindings);
    assert!(
        invalid.is_empty(),
        "generated bindings contain manual Default impls over structs with \
         invalid zero representations: {}",
        invalid.join(", ")
    );
}

/// Validates the shipped pregenerated bindings selected for this build
/// with the same manual-`Default` check applied to freshly generated
/// bindings, so regenerating (or hand-editing) the pregenerated files
/// cannot silently reintroduce invalid zeroed structs.
fn validate_pregenerated_bindings_defaults() {
    let file = manifest_dir()
        .join("src")
        .join(format!("{}.rs", target_platform_prefix("crypto")));
    let content = std::fs::read_to_string(&file).unwrap_or_else(|e| {
        panic!(
            "Could not read pregenerated bindings {} to validate manual Default impls: {e}. \
             Refusing to skip the validation.",
            file.display()
        )
    });
    let invalid = default_impls_with_invalid_zero_fields(&content);
    assert!(
        invalid.is_empty(),
        "pregenerated bindings {} contain manual Default impls over structs with \
         invalid zero representations: {}",
        file.display(),
        invalid.join(", ")
    );
}

#[cfg(any(feature = "bindgen", feature = "fips"))]
fn generate_bindings(manifest_dir: &Path, prefix: &Option<String>, bindings_path: &PathBuf) {
    let options = BindingOptions {
        build_prefix: prefix.clone(),
        include_ssl: cfg!(feature = "ssl"),
        disable_prelude: true,
    };

    let bindings = sys_bindgen::generate_bindings(manifest_dir, &options).to_string();
    let bindings = fix_va_list_args(&bindings, &effective_target());
    assert_generated_defaults_valid(&bindings);
    std::fs::write(bindings_path, strip_binding_link_prefixes(&bindings))
        .expect("written bindings");
}

#[cfg(any(feature = "bindgen", feature = "fips"))]
fn generate_src_bindings(manifest_dir: &Path, prefix: &Option<String>, src_bindings_path: &Path) {
    let bindings = sys_bindgen::generate_bindings(
        manifest_dir,
        &BindingOptions {
            build_prefix: prefix.clone(),
            include_ssl: false,
            ..Default::default()
        },
    )
    .to_string();
    let bindings = fix_va_list_args(&bindings, &effective_target());
    assert_generated_defaults_valid(&bindings);
    std::fs::write(src_bindings_path, strip_binding_link_prefixes(&bindings))
        .expect("write bindings");
}

pub(crate) fn emit_rustc_cfg(cfg: &str) {
    let cfg = cfg.replace('-', "_");
    emit_warning(format!("Emitting configuration: cargo:rustc-cfg={cfg}"));
    println!("cargo:rustc-cfg={cfg}");
}

fn emit_warning<T: AsRef<str>>(message: T) {
    // Cargo directives are line-based: a newline in an interpolated env
    // value or path would be parsed as a fresh directive. Flatten
    // CR/LF centrally so no caller can inject directives via values.
    let sanitized: String = message
        .as_ref()
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    println!("cargo:warning={sanitized}");
}

/// Set once the crate is configured to compile `OUT_DIR/bindings.rs` instead of the bindings
/// under `src/`.
static USE_OUT_DIR_BINDINGS: AtomicBool = AtomicBool::new(false);

/// Configures the crate to compile `OUT_DIR/bindings.rs`, which takes precedence over the
/// bindings under `src/` (see `src/lib.rs`).
pub(crate) fn use_out_dir_bindings() {
    USE_OUT_DIR_BINDINGS.store(true, Ordering::Relaxed);
    emit_rustc_cfg("use_bindgen_pregenerated");
}

const NATIVE_PRIVATE_SEED_CFG: &str = "aws_lc_has_native_private_seed";

/// Exports the path of the bindings file the crate compiles as `bindings`, so that dependents'
/// build scripts can check which AWS-LC functions it declares. This mirrors the `cfg` selection
/// in `src/lib.rs`.
///
/// Also sets `cfg(aws_lc_has_native_private_seed)` if those bindings declare
/// `EVP_PKEY_get_private_seed`.
fn emit_bindings_metadata(manifest_dir: &Path) {
    let bindings = if USE_OUT_DIR_BINDINGS.load(Ordering::Relaxed) {
        out_dir().join("bindings.rs")
    } else {
        let bindings = manifest_dir
            .join("src")
            .join(format!("{}.rs", target_platform_prefix("crypto")));
        // Watch binding inputs, not files written by this build script.
        if !is_pregenerating_bindings() {
            println!("cargo:rerun-if-changed={}", bindings.display());
        }
        bindings
    };
    println!("cargo:bindings={}", bindings.display());
    let contents = std::fs::read_to_string(&bindings).unwrap_or_else(|err| {
        panic!(
            "Unable to read selected bindings {}: {err}",
            bindings.display()
        )
    });
    if declares_private_seed(&contents) {
        emit_rustc_cfg(NATIVE_PRIVATE_SEED_CFG);
    }
}

#[allow(dead_code)]
fn target_family() -> String {
    cargo_env("CARGO_CFG_TARGET_FAMILY")
}

fn target_os() -> String {
    cargo_env("CARGO_CFG_TARGET_OS")
}

fn target_arch() -> String {
    cargo_env("CARGO_CFG_TARGET_ARCH")
}

#[allow(unused)]
fn target_env() -> String {
    cargo_env("CARGO_CFG_TARGET_ENV")
}

/// Whether the target ABI is MSVC (a `*-pc-windows-msvc` target).
///
/// This reflects the target ABI only and is the right signal for ABI/CRT/SDK
/// decisions (MSVC CRT linkage, `_CRT_SECURE_NO_WARNINGS`, the `clang-cl`
/// dependency checks). It is *not* a reliable signal for the compiler's flag
/// *dialect*: a `*-pc-windows-msvc` target can be built with plain `clang` in
/// GNU driver mode (e.g. `CC=clang`), which needs GNU-style flags. For dialect
/// decisions use `compiler_is_cl_like` instead.
fn target_is_msvc() -> bool {
    target_env() == "msvc"
}

/// Whether the active C compiler is driven in MSVC "cl" mode (`cl.exe` or
/// `clang-cl`), which is what determines cl-style flag *dialect* (`/Fo`, `/FI`,
/// `/Od`, no `--param ...`).
///
/// Driver mode is a property of the *compiler*, not the target ABI, and the two
/// can diverge in both directions:
/// - plain `clang` targeting `*-pc-windows-msvc` runs in GNU mode and needs
///   GNU-style flags (so the target ABI alone is not enough), and
/// - `cc::Tool::is_like_msvc()` can misclassify `clang-cl` as plain Clang when
///   its probe misfires in a sandbox (e.g. cargo-xwin), emitting GNU-only flags
///   to a cl-mode driver (so `is_like_msvc()` alone is not enough).
///
/// `clang` selects its driver mode from `argv[0]`, so a `clang-cl`/`cl` program
/// name is an authoritative fallback when `cc`'s family probe is unreliable.
/// See: <https://github.com/aws/aws-lc-rs/issues/1146>
pub(crate) fn compiler_is_cl_like(compiler: &cc::Tool) -> bool {
    compiler.is_like_msvc() || program_name_is_cl_driver(compiler.path())
}

/// Whether a compiler program name selects clang's cl driver mode (`clang-cl`)
/// or is `cl` itself. Robust fallback for `compiler_is_cl_like`.
pub(crate) fn program_name_is_cl_driver(path: &Path) -> bool {
    match path.file_name().and_then(OsStr::to_str) {
        Some(name) => {
            let name = name.to_ascii_lowercase();
            name.contains("clang-cl") || name == "cl" || name == "cl.exe"
        }
        None => false,
    }
}

#[allow(unused)]
fn target_vendor() -> String {
    cargo_env("CARGO_CFG_TARGET_VENDOR")
}

fn target() -> String {
    cargo_env("TARGET")
}

pub(crate) fn is_cross_compiling() -> bool {
    cargo_env("HOST") != target()
}

fn crate_name() -> String {
    cargo_env("CARGO_PKG_NAME")
}

/// Formats the full environment variable name for the current crate + given
/// suffix (e.g. `"SYSTEM_DIR"` → `"AWS_LC_SYS_SYSTEM_DIR"`).
pub(crate) fn crate_env_var_name(name: &str) -> String {
    let crate_name = crate_name().to_uppercase().replace('-', "_");
    format!("{crate_name}_{name}")
}

fn effective_target() -> String {
    unsafe {
        let override_target = (*std::ptr::addr_of!(SYS_EFFECTIVE_TARGET)).clone();
        if !override_target.is_empty() {
            return override_target;
        }
    }
    let target = target();
    match target.as_str() {
        "x86_64-alpine-linux-musl" => "x86_64-unknown-linux-musl".to_string(),
        "aarch64-alpine-linux-musl" => "aarch64-unknown-linux-musl".to_string(),
        _ => target,
    }
}

#[allow(unused)]
fn target_underscored() -> String {
    effective_target().replace('-', "_")
}

pub(crate) fn out_dir() -> PathBuf {
    let out = PathBuf::from(cargo_env("OUT_DIR"));
    #[cfg(windows)]
    let out = to_short_path(&out);
    out
}

/// Copies `src` over `dest`, leaving the copy writable.
///
/// `fs::copy` propagates the source's permission bits, so copying out of a
/// read-only location (the Nix store, say) would otherwise leave a read-only
/// file that the next overwrite cannot open (aws/aws-lc-rs#1193).
pub(crate) fn copy_writable(src: &Path, dest: &Path) -> Result<(), String> {
    // Removal needs write permission on the directory, overwriting in place on
    // the file; try both.
    if remove_existing(dest).is_err() {
        grant_write_permission(dest);
    }
    std::fs::copy(src, dest).map_err(|e| {
        format!(
            "Failed to copy {} to {}: {e}",
            src.display(),
            dest.display()
        )
    })?;
    // nasm -o and bindgen write these same paths without clearing read-only first.
    grant_write_permission(dest);
    Ok(())
}

fn remove_existing(path: &Path) -> std::io::Result<()> {
    // Only Windows refuses to remove a read-only file -- through at least Rust
    // 1.85; std fixed it by 1.90, but our MSRV is 1.71.
    #[cfg(windows)]
    grant_write_permission(path);
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn grant_write_permission(path: &Path) {
    let Ok(metadata) = std::fs::metadata(path) else {
        return;
    };
    let mut permissions = metadata.permissions();
    if !permissions.readonly() {
        return;
    }
    #[cfg(unix)]
    {
        // `set_readonly(false)` would widen this to 0o666.
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(permissions.mode() | 0o200);
    }
    #[cfg(windows)]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
    }
    let _ = std::fs::set_permissions(path, permissions);
}

/// On Windows, convert a path to its 8.3 short form to avoid `MAX_PATH` (260 char) limits
/// when cl.exe is invoked with deeply nested source trees (e.g. Bazel runfiles).
#[cfg(windows)]
fn to_short_path(path: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    extern "system" {
        fn GetShortPathNameW(
            lpszLongPath: *const u16,
            lpszShortPath: *mut u16,
            cchBuffer: u32,
        ) -> u32;
    }
    const MAX_PATH: usize = 260;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let len = unsafe { GetShortPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if len == 0 {
        return path.to_path_buf();
    }
    let mut buf = vec![0u16; len as usize];
    let result = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), len) };
    if result == 0 {
        return path.to_path_buf();
    }
    buf.truncate(result as usize);
    let short_path = PathBuf::from(std::ffi::OsString::from_wide(&buf));

    let original_len = wide.len() - 1;
    if original_len >= MAX_PATH && (result as usize) >= MAX_PATH {
        emit_warning(format!(
            "Path length ({original_len}) exceeds MAX_PATH ({MAX_PATH}) and 8.3 short name \
             conversion was ineffective. 8.3 short names may be disabled on this volume. \
             See: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-8dot3name"
        ));
    }

    short_path
}

fn current_dir() -> PathBuf {
    std::env::current_dir().expect("failed to determine current directory")
}

/// Whether a sanitizer was requested via the legacy `asan` Cargo feature.
/// Builder selection must honor this exactly like the `SANITIZER` env var:
/// previously only the env var forced the CMake builder, so
/// `--features asan` alone silently selected the cc builder and the
/// requested sanitization never happened.
fn feature_sanitizer_requested() -> bool {
    cfg!(feature = "asan")
}

fn any_sanitizer_requested() -> bool {
    sanitizer().is_some() || feature_sanitizer_requested()
}

/// Pure conflict predicate for builder selection: a sanitizer (env or
/// feature) cannot be honored by the cc builder, so an explicit
/// `<crate>_CMAKE_BUILDER=0` conflicts with any sanitizer request.
fn sanitizer_builder_conflict(
    env_sanitizer: Option<&str>,
    feature_asan: bool,
    cmake_builder: Option<bool>,
) -> bool {
    (env_sanitizer.is_some() || feature_asan) && cmake_builder == Some(false)
}

fn get_builder(prefix: &Option<String>, manifest_dir: &Path, out_dir: &Path) -> Box<dyn Builder> {
    let cmake_builder_builder = || {
        Box::new(CmakeBuilder::new(
            manifest_dir.to_path_buf(),
            out_dir.to_path_buf(),
            prefix.clone(),
            OutputLibType::default(),
        ))
    };

    if let Some(install_dir) = get_system_dir_path() {
        // SYSTEM_DIR and USE_SYSTEM=0 are contradictory ("use this install" vs
        // "never use a system install"); fail rather than silently honoring one.
        assert!(
            use_system() != Some(false),
            "{system_dir} is set but {use_system}=0 forbids a system install.\n\
             Unset one: keep {system_dir} to link it, or {use_system}=0 to build from source.",
            system_dir = crate_env_var_name("SYSTEM_DIR"),
            use_system = crate_env_var_name("USE_SYSTEM"),
        );
        return Box::new(SystemLib::new(
            manifest_dir.to_path_buf(),
            install_dir,
            get_system_bindings_path(),
            get_system_skip_version_check(),
        ));
    }

    // No explicit SYSTEM_DIR. Auto-detection is opt-in: it runs only when
    // USE_SYSTEM=1 explicitly asks for a system install, or when the user
    // has pointed at one via OPENSSL_DIR / OPENSSL_INCLUDE_DIR /
    // OPENSSL_LIB_DIR (the openssl-sys convention, where those variables
    // are an explicit statement of intent). A merely-present distro
    // AWS-LC discovered via pkg-config must not silently replace the
    // bundled, pinned sources. USE_SYSTEM=0 disables detection entirely;
    // unset USE_SYSTEM with no OPENSSL_* pointer builds from source.
    let openssl_env_points_somewhere = optional_env_target("OPENSSL_DIR").is_some()
        || optional_env_target("OPENSSL_INCLUDE_DIR").is_some()
        || optional_env_target("OPENSSL_LIB_DIR").is_some();
    let detection_requested = use_system() == Some(true) || openssl_env_points_somewhere;
    if use_system() != Some(false) && detection_requested {
        let outcome = system_detect::detect_system_awslc_detailed(manifest_dir);
        if let Some(system_lib) = outcome.system {
            // Mirror the explicit path's global state so is_bindgen_required()
            // and the other get_system_dir_path() consumers agree we are
            // linking a system library.
            set_system_dir(system_lib.marker_dir().to_path_buf());
            return Box::new(system_lib);
        }
        // Detection found nothing usable. Fall through to a source build unless
        // USE_SYSTEM=1 demands a system install, in which case fail.
        assert!(
            use_system() != Some(true),
            "{use_system}=1 requires a system-installed AWS-LC, but none was found.\n\
             Set {system_dir} to point at an install, provide OPENSSL_DIR, or unset \
             {use_system} to build from source.\n\
             Re-run with `-vv` to see why each discovered candidate was rejected.",
            use_system = crate_env_var_name("USE_SYSTEM"),
            system_dir = crate_env_var_name("SYSTEM_DIR"),
        );
        // An explicit OPENSSL_* pointer to an existing (but rejected)
        // install is a statement of intent: fail loudly instead of
        // silently substituting a bundled source build the user did not
        // ask for (which is also non-FIPS even when FIPS was expected).
        // Environments that share OPENSSL_* with a non-AWS-LC OpenSSL
        // (e.g. for openssl-sys) can opt back into fallback with
        // <crate>_ALLOW_SYSTEM_FALLBACK=1.
        if openssl_env_points_somewhere && outcome.env_candidate_existed {
            let allow_fallback = env_crate_var_to_bool("ALLOW_SYSTEM_FALLBACK").unwrap_or(false);
            assert!(
                allow_fallback,
                "OPENSSL_DIR/OPENSSL_INCLUDE_DIR/OPENSSL_LIB_DIR points at an existing \
                 install, but no usable system AWS-LC was found there (see warnings above). \
                 Refusing to silently fall back to the bundled source build. \
                 Fix the install path, unset the OPENSSL_* variables, or set {}=1 \
                 to fall back to the bundled source anyway.",
                crate_env_var_name("ALLOW_SYSTEM_FALLBACK")
            );
        }
    }

    if is_no_asm() {
        let opt_level = cargo_env("OPT_LEVEL");
        assert!(
            no_asm_allowed(&opt_level),
            "{}=1 requires Cargo opt-level 0, s, or z (got {opt_level})",
            crate_env_var_name("NO_ASM")
        );
        emit_warning("Disabling assembly code usage.");
    }

    if is_fips_build() {
        return cmake_builder_builder();
    }

    let cc_builder_builder = || {
        Box::new(CcBuilder::new(
            manifest_dir.to_path_buf(),
            out_dir.to_path_buf(),
            prefix.clone(),
            OutputLibType::default(),
        ))
    };

    // A sanitizer (env var or legacy `asan` feature) requires the CMake
    // builder (the cc builder has no sanitizer configuration). Previously
    // an explicit `<crate>_CMAKE_BUILDER=0` silently overrode this and
    // dropped the requested sanitizer, and the `asan` feature alone did
    // not select CMake at all; fail loudly on the conflict instead.
    assert!(
        !sanitizer_builder_conflict(
            sanitizer().as_deref(),
            feature_sanitizer_requested(),
            is_cmake_builder(),
        ),
        "a sanitizer is requested ({} env var and/or `asan` feature) but {}=0 forces \
         the cc builder, which cannot honor a sanitizer. Unset {} (or set {}=1).",
        crate_env_var_name("SANITIZER"),
        crate_env_var_name("CMAKE_BUILDER"),
        crate_env_var_name("CMAKE_BUILDER"),
        crate_env_var_name("CMAKE_BUILDER"),
    );
    if let Some(val) = is_cmake_builder() {
        let builder: Box<dyn Builder> = if val {
            cmake_builder_builder()
        } else {
            cc_builder_builder()
        };
        builder.check_dependencies().unwrap();
        return builder;
    } else if is_no_asm() || any_sanitizer_requested() {
        let builder = cmake_builder_builder();
        builder.check_dependencies().unwrap();
        return builder;
    } else if !is_bindgen_required() {
        let cc_builder = cc_builder_builder();
        if cc_builder.check_dependencies().is_ok() {
            return cc_builder;
        }
    }
    let cmake_builder = cmake_builder_builder();
    cmake_builder.check_dependencies().unwrap();
    cmake_builder
}

trait Builder {
    fn check_dependencies(&self) -> Result<(), String>;
    fn build(&self) -> Result<(), String>;
    fn name(&self) -> &str;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CStdRequested {
    C99,
    C11,
    None,
}

impl CStdRequested {
    fn from_env() -> Self {
        if let Some(val) = optional_env_crate_target("C_STD") {
            let cstd = match val.as_str() {
                "99" | "c99" => CStdRequested::C99,
                "11" | "c11" => CStdRequested::C11,
                other => panic!(
                    "Invalid {} value: {other:?}. Expected \"99\"/\"c99\", \"11\"/\"c11\", or unset.",
                    crate_env_var_name("C_STD")
                ),
            };
            emit_warning(format!("SYS_C_STD environment variable set: {cstd:?}"));
            return cstd;
        }
        CStdRequested::None
    }
}

static mut PREGENERATED: bool = false;
static mut SYS_NO_PREFIX: bool = false;
static mut SYS_PREGENERATING_BINDINGS: bool = false;
static mut SYS_EXTERNAL_BINDGEN: Option<bool> = None;
static mut SYS_NO_ASM: bool = false;
static mut SYS_PREBUILT_NASM: Option<bool> = None;
static mut SYS_CMAKE_BUILDER: Option<bool> = None;
static mut SYS_NO_PREGENERATED_SRC: bool = false;
static mut SYS_SMALL: Option<bool> = None;
static mut SYS_EFFECTIVE_TARGET: String = String::new();
static mut SYS_NO_JITTER_ENTROPY: Option<bool> = None;
static mut SYS_INCLUDES: Option<Vec<PathBuf>> = None;
static mut SYS_SANITIZER: Option<String> = None;
static mut SYS_LINK_WHOLE_ARCHIVE: bool = false;
static mut SYS_STATIC: Option<bool> = None;
static mut SYS_SYSTEM_DIR: Option<PathBuf> = None;
static mut SYS_USE_SYSTEM: Option<bool> = None;
static mut SYS_SYSTEM_BINDINGS: Option<PathBuf> = None;
static mut SYS_SYSTEM_SKIP_VERSION_CHECK: bool = false;
static mut SYS_C_STD: CStdRequested = CStdRequested::None;

fn initialize() {
    unsafe {
        SYS_NO_PREFIX = env_crate_var_to_bool("NO_PREFIX").unwrap_or(false);
        SYS_PREGENERATING_BINDINGS =
            env_crate_var_to_bool("PREGENERATING_BINDINGS").unwrap_or(false);
        SYS_EXTERNAL_BINDGEN = env_crate_var_to_bool("EXTERNAL_BINDGEN");
        SYS_NO_ASM = env_crate_var_to_bool("NO_ASM").unwrap_or(false);
        SYS_PREBUILT_NASM = env_crate_var_to_bool("PREBUILT_NASM");
        SYS_C_STD = CStdRequested::from_env();
        SYS_CMAKE_BUILDER = env_crate_var_to_bool("CMAKE_BUILDER");
        SYS_NO_PREGENERATED_SRC = env_crate_var_to_bool("NO_PREGENERATED_SRC").unwrap_or(false);
        SYS_SMALL = env_crate_var_to_bool("SMALL");
        SYS_EFFECTIVE_TARGET = optional_env_crate_target("EFFECTIVE_TARGET").unwrap_or_default();
        SYS_NO_JITTER_ENTROPY = env_crate_var_to_bool("NO_JITTER_ENTROPY");
        SYS_INCLUDES =
            optional_env_crate_target("INCLUDES").map(|v| std::env::split_paths(&v).collect());
        SYS_SANITIZER = optional_env_crate_target("SANITIZER").map(|v| v.to_lowercase());
        SYS_LINK_WHOLE_ARCHIVE = env_crate_var_to_bool("LINK_WHOLE_ARCHIVE").unwrap_or(false);
        SYS_STATIC = env_crate_var_to_bool("STATIC");
        SYS_SYSTEM_DIR = optional_env_crate_target("SYSTEM_DIR").map(PathBuf::from);
        SYS_USE_SYSTEM = env_crate_var_to_bool("USE_SYSTEM");
        SYS_SYSTEM_BINDINGS = optional_env_crate_target("SYSTEM_BINDINGS").map(PathBuf::from);
        SYS_SYSTEM_SKIP_VERSION_CHECK =
            env_crate_var_to_bool("SYSTEM_SKIP_VERSION_CHECK").unwrap_or(false);
    }

    assert!(
        !is_fips_crate() || is_fips_build(),
        "aws-lc-fips-sys requires 'fips' feature to be enabled.",
    );

    // Emitted here because is_small() is called multiple times per build.
    if is_fips_crate() && is_small() {
        emit_warning(
            "OPENSSL_SMALL is being applied to a FIPS build. \
             This changes the compiled module and may affect FIPS validation status. \
             Consult your compliance requirements before shipping this configuration.",
        );
    }

    if !is_external_bindgen_requested().unwrap_or(false)
        && (is_pregenerating_bindings() || !has_bindgen_feature())
        && !cfg!(feature = "ssl")
    {
        if is_all_bindings() {
            let target = effective_target();
            let supported_platform = match (is_fips_crate(), target.as_str()) {
                (
                    _,
                    "aarch64-apple-darwin"
                    | "aarch64-unknown-linux-gnu"
                    | "aarch64-unknown-linux-musl"
                    | "x86_64-apple-darwin"
                    | "x86_64-unknown-linux-gnu"
                    | "x86_64-unknown-linux-musl",
                )
                | (
                    false,
                    "aarch64-linux-android"
                    | "aarch64-pc-windows-msvc"
                    | "i686-pc-windows-msvc"
                    | "i686-unknown-linux-gnu"
                    | "riscv64gc-unknown-linux-gnu"
                    | "x86_64-pc-windows-gnu"
                    | "x86_64-pc-windows-msvc",
                ) => Some(target),
                _ => None,
            };
            if let Some(platform) = supported_platform {
                emit_rustc_cfg(platform.as_str());
                unsafe {
                    PREGENERATED = true;
                }
            }
        } else if !is_fips_crate() && universal_bindings_supported(&effective_target()) {
            emit_rustc_cfg("universal");
            unsafe {
                PREGENERATED = true;
            }
        } else if !is_all_bindings() && !is_fips_crate() {
            // Universal bindings would be ABI-wrong on this target (see
            // `universal_bindings_supported`); leave PREGENERATED unset so
            // `is_bindgen_required()` falls back to bindgen instead of
            // silently using the wrong-ABI bindings.
            emit_warning(format!(
                "Pregenerated universal bindings are not ABI-correct for target {}; \
                 falling back to bindgen.",
                effective_target()
            ));
        }
    }

    if has_pregenerated() {
        validate_pregenerated_bindings_defaults();
    }
}

fn is_bindgen_required() -> bool {
    // The system library path uses pre-generated bindings shipped with the
    // install; bindgen is never needed.
    if get_system_dir_path().is_some() {
        return false;
    }
    is_no_prefix()
        || is_pregenerating_bindings()
        || is_external_bindgen_requested().unwrap_or(false)
        || has_bindgen_feature()
        || !has_pregenerated()
}

#[cfg(any(feature = "bindgen", feature = "fips"))]
fn internal_bindgen_supported() -> bool {
    let cv = bindgen::clang_version();
    emit_warning(format!("Clang version: {}", cv.full));
    true
}

fn is_no_prefix() -> bool {
    unsafe { SYS_NO_PREFIX }
}

fn is_pregenerating_bindings() -> bool {
    unsafe { SYS_PREGENERATING_BINDINGS }
}

fn is_external_bindgen_requested() -> Option<bool> {
    unsafe { SYS_EXTERNAL_BINDGEN }
}

fn is_no_asm() -> bool {
    unsafe { SYS_NO_ASM }
}

fn no_asm_allowed(opt_level: &str) -> bool {
    matches!(opt_level, "0" | "s" | "z")
}

/// Whether the pregenerated "universal" bindings are ABI-correct for
/// `target_triple`. They were generated on a 64-bit LP64 target and hardcode
/// word-sized types such as `BN_ULONG = u64` (vs `u32` on 32-bit targets)
/// and `c_ulong` returns. On 32-bit or LLP64 (Windows) targets every
/// `BN_*_word` signature would be ABI-wrong, so callers must fall back to
/// bindgen there instead of emitting `cfg(universal)`.
fn universal_bindings_supported(target_triple: &str) -> bool {
    let mut parts = target_triple.split('-');
    let arch = parts.next().unwrap_or("");
    let os = parts.nth(1).unwrap_or("");
    let is_64bit = arch.ends_with("64") || arch.starts_with("riscv64") || arch == "s390x";
    // Windows is LLP64 (`long` is 32-bit); universal bindings assume LP64.
    is_64bit && os != "windows"
}

pub(crate) fn is_small() -> bool {
    // An explicit setting takes precedence over opt-level detection.
    if let Some(explicit) = unsafe { SYS_SMALL } {
        return explicit;
    }
    // aws-lc-fips-sys tracks a certification-track FIPS module whose exact shape
    // matters: size optimization requires an explicit AWS_LC_FIPS_SYS_SMALL=1.
    // Mainline FIPS-mode builds (`fips` feature) use normal opt-level detection.
    if is_fips_crate() {
        return false;
    }
    matches!(cargo_env("OPT_LEVEL").as_str(), "z" | "s")
}

fn sanitizer() -> Option<String> {
    unsafe { (*std::ptr::addr_of!(SYS_SANITIZER)).clone() }
}

fn is_cmake_builder() -> Option<bool> {
    if is_no_pregenerated_src() {
        Some(true)
    } else {
        unsafe { SYS_CMAKE_BUILDER }
    }
}

fn is_static_library() -> Option<bool> {
    unsafe { SYS_STATIC }
}

fn is_no_pregenerated_src() -> bool {
    unsafe { SYS_NO_PREGENERATED_SRC }
}

/// Returns true when the build script should ask rustc to link the produced
/// `libcrypto` archive with the `+whole-archive` modifier. This is intended
/// for CI use only and is enabled via `AWS_LC_SYS_LINK_WHOLE_ARCHIVE=1`.
///
/// `+whole-archive` on its own is necessary but not sufficient to catch
/// missing internal symbol references: the linker may still strip
/// unreferenced sections (Linux/LLD: `--gc-sections`; Apple ld:
/// `-dead_strip`) before final symbol resolution, so unresolved references
/// inside dead-stripped objects never produce link errors. To make this
/// flag effective, callers should also set `RUSTFLAGS="-C link-dead-code=yes"`
/// to tell rustc not to enable section GC. The CI job that exercises this
/// flag does both.
fn is_link_whole_archive() -> bool {
    unsafe { SYS_LINK_WHOLE_ARCHIVE }
}

fn disable_jitter_entropy() -> Option<bool> {
    unsafe { SYS_NO_JITTER_ENTROPY }
}

pub(crate) fn get_system_dir_path() -> Option<PathBuf> {
    unsafe { (*std::ptr::addr_of!(SYS_SYSTEM_DIR)).clone() }
}

/// Records an auto-detected install prefix as if it had been supplied via
/// `<crate>_SYSTEM_DIR`. This makes every downstream consumer of
/// `get_system_dir_path` — most importantly `is_bindgen_required` — observe
/// the same state as the explicit path, so detection can never both link a
/// system library and run bindgen.
fn set_system_dir(install_dir: PathBuf) {
    unsafe {
        SYS_SYSTEM_DIR = Some(install_dir);
    }
}

/// The tri-state `<crate>_USE_SYSTEM` control:
/// - `None` (unset): build from source, unless `OPENSSL_DIR` /
///   `OPENSSL_INCLUDE_DIR` / `OPENSSL_LIB_DIR` explicitly points at an
///   install, in which case detection runs (but remains best-effort).
/// - `Some(false)`: skip detection entirely; build from source.
/// - `Some(true)`: detect and require a system install; hard-fail if none
///   is found.
fn use_system() -> Option<bool> {
    unsafe { SYS_USE_SYSTEM }
}

pub(crate) fn get_system_bindings_path() -> Option<PathBuf> {
    unsafe { (*std::ptr::addr_of!(SYS_SYSTEM_BINDINGS)).clone() }
}

pub(crate) fn get_system_skip_version_check() -> bool {
    unsafe { SYS_SYSTEM_SKIP_VERSION_CHECK }
}

/// Returns true if jitter entropy should be built. This is false when the user
/// explicitly set `AWS_LC_SYS_NO_JITTER_ENTROPY=1`, or when auto-detection
/// determined that required headers are unavailable.
fn should_build_jitter_entropy() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();

    // If the user explicitly set the env var, respect it unconditionally.
    if let Some(val) = disable_jitter_entropy() {
        return !val;
    }

    *AVAILABLE.get_or_init(|| {
        // wasm/emscripten targets do not support CPU jitter entropy.
        if target_arch().starts_with("wasm") {
            return false;
        }
        // The current FIPS branch does not include jitter entropy.
        if is_fips_build() {
            return true;
        }
        // Only Apple targets need the CoreServices header.
        if target_vendor() != "apple" {
            return true;
        }
        probe_apple_core_services()
    })
}

/// Probes whether `CoreServices/CoreServices.h` is available for the current
/// target toolchain. On Apple targets, jitterentropy requires this header which
/// is only present when the macOS SDK is installed. When cross-compiling to
/// Apple targets from non-macOS hosts (e.g., Linux → macOS via cargo-zigbuild),
/// this header is typically missing.
fn probe_apple_core_services() -> bool {
    let probe_dir = out_dir().join("out-apple_core_services_check");
    let src_dir = probe_dir.join("src");
    let _ = std::fs::create_dir_all(&src_dir);
    let source_file = src_dir.join("apple_core_services_check.c");
    if std::fs::write(&source_file, "#include <CoreServices/CoreServices.h>\n").is_err() {
        // A probe that could not run must not assume the header exists:
        // jitterentropy without its required header would fail to compile
        // much less clearly later. Disabling jitterentropy is the safe
        // fallback (other entropy sources remain).
        emit_warning("Failed to write CoreServices probe file; assuming unavailable.");
        return false;
    }

    let mut cc_build = cc::Build::default();
    cc_build.file(&source_file).out_dir(&probe_dir);
    let available = cc_build.try_compile_intermediates().is_ok();
    let _ = std::fs::remove_dir_all(&probe_dir);

    if !available {
        emit_warning(
            "CoreServices/CoreServices.h not available; \
             automatically disabling CPU jitter entropy.",
        );
    }
    available
}

fn build_kind() -> &'static str {
    if is_cross_compiling() {
        "TARGET"
    } else {
        "HOST"
    }
}

/// The crate-prefixed (e.g. `AWS_LC_SYS_CC`) override of a standard variable.
/// As in cc-rs, a target-specific variable beats a build-kind one, which beats
/// the plain one.
fn crate_tool_override(name: &str) -> Option<String> {
    let kind_name = crate_env_var_name(&format!("{}_{name}", build_kind()));
    let plain_name = crate_env_var_name(name);
    [
        env_name_for_target(&kind_name),
        env_name_for_target(&plain_name),
        kind_name,
        plain_name,
    ]
    .into_iter()
    .find_map(optional_env)
}

/// Names cc-rs checks for `name`, from most specific to least specific, with a
/// `<kind>_<name>` form for each of `kinds`. Free of duplicates, so that each
/// name can be guarded independently.
fn cc_env_names_for_kinds(name: &str, kinds: &[&str]) -> Vec<String> {
    let target = target();
    let mut names = vec![format!("{name}_{target}")];
    let normalized = format!("{name}_{}", target.replace(['-', '.'], "_"));
    if !names.contains(&normalized) {
        names.push(normalized);
    }
    names.extend(kinds.iter().map(|kind| format!("{kind}_{name}")));
    names.push(name.to_owned());
    names
}

/// Names cc-rs checks for `name` in this build, from most specific to least specific.
fn cc_env_names(name: &str) -> Vec<String> {
    cc_env_names_for_kinds(name, &[build_kind()])
}

/// Promotes explicit crate overrides (e.g. `AWS_LC_SYS_CC`) into the variables
/// cc-rs reads; cc-rs's own variables are otherwise left to its precedence.
/// An override goes in the most specific name, the literal triple, so that it
/// wins even over a user-set one. Must run before the first compiler lookup.
fn export_crate_overrides() {
    // cmake-rs disables cc's Cargo metadata, so track cc's inputs here.
    for name in ["CC", "CXX", "CFLAGS", "CPPFLAGS"] {
        for key in cc_env_names(name) {
            println!("cargo:rerun-if-env-changed={key}");
        }
    }
    for name in ["CC", "CXX", "CFLAGS"] {
        let Some(value) = crate_tool_override(name) else {
            continue;
        };
        let names = cc_env_names(name);
        if name == "CFLAGS" {
            // cc accumulates the flags of every name, so an override replaces
            // the CFLAGS family (not CPPFLAGS) only if the others are cleared.
            let _lock = acquire_env_lock();
            for key in &names[1..] {
                #[allow(unused_unsafe)]
                unsafe {
                    env::remove_var(key);
                }
            }
        }
        set_env(&names[0], value);
    }
}

fn use_prebuilt_nasm() -> bool {
    target_os() == "windows"
        && target_arch() == "x86_64"
        && !is_no_asm()
        && !test_nasm_command() // NASM not found in environment
        && Some(false) != allow_prebuilt_nasm() // not prevented by environment
        && !is_disable_prebuilt_nasm() // not prevented by feature
        // permitted by environment or by feature
        && (Some(true) == allow_prebuilt_nasm() || is_prebuilt_nasm())
}

fn allow_prebuilt_nasm() -> Option<bool> {
    unsafe { SYS_PREBUILT_NASM }
}

fn requested_c_std() -> CStdRequested {
    unsafe { SYS_C_STD }
}

fn has_bindgen_feature() -> bool {
    cfg!(feature = "bindgen")
}

fn has_pregenerated() -> bool {
    unsafe { PREGENERATED }
}

fn test_nasm_command() -> bool {
    // Memoized: `use_prebuilt_nasm` calls this on every check, and the
    // `nasm -version` subprocess must not be re-executed each time.
    static NASM_AVAILABLE: OnceLock<bool> = OnceLock::new();
    *NASM_AVAILABLE.get_or_init(|| {
        let status = execute_command("nasm".as_ref(), &["-version".as_ref()]).status;
        if !status {
            emit_warning("NASM command not found or failed to execute.");
        }
        status
    })
}

fn find_clang_cl() -> Option<OsString> {
    static CACHE: OnceLock<Option<OsString>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            // Check if clang-cl is directly available (e.g., in PATH)
            if execute_command("clang-cl".as_ref(), &["--version".as_ref()]).status {
                return Some("clang-cl".into());
            }

            // Try to find clang-cl in a Visual Studio installation
            find_clang_cl_in_vs()
        })
        .clone()
}

fn find_clang_cl_in_vs() -> Option<OsString> {
    // Use the cc crate's VS discovery (which calls vswhere internally) to
    // locate the VS installation, then look for clang-cl relative to it.
    let tool = cc::windows_registry::find_tool(&target(), "cl.exe")?;
    let cl_path = tool.path().to_path_buf();

    // cl.exe lives deep inside the VS installation:
    //   <VS>/VC/Tools/MSVC/<ver>/bin/<host>/<target>/cl.exe
    // clang-cl lives at:
    //   <VS>/VC/Tools/Llvm/<arch>/bin/clang-cl.exe
    // Walk up from cl.exe until we find the VS root.
    for ancestor in cl_path.ancestors() {
        let vc_llvm = ancestor.join("VC").join("Tools").join("Llvm");
        if vc_llvm.exists() {
            for arch_dir in &["ARM64", "x64"] {
                let clang_cl = vc_llvm.join(arch_dir).join("bin").join("clang-cl.exe");
                if clang_cl.exists()
                    && execute_command(clang_cl.as_os_str(), &["--version".as_ref()]).status
                {
                    emit_warning(format!("Found clang-cl at: {}", clang_cl.display()));
                    return Some(clang_cl.into_os_string());
                }
            }
            break;
        }
    }

    None
}

fn test_clang_cl_command() -> bool {
    find_clang_cl().is_some()
}

fn prepare_cargo_cfg() {
    if cfg!(clippy) {
        println!("cargo:rustc-check-cfg=cfg({NATIVE_PRIVATE_SEED_CFG})");
        println!("cargo:rustc-check-cfg=cfg(use_bindgen_pregenerated)");
        println!("cargo:rustc-check-cfg=cfg(aarch64_linux_android)");
        println!("cargo:rustc-check-cfg=cfg(aarch64_apple_darwin)");
        println!("cargo:rustc-check-cfg=cfg(aarch64_pc_windows_msvc)");
        println!("cargo:rustc-check-cfg=cfg(aarch64_unknown_linux_gnu)");
        println!("cargo:rustc-check-cfg=cfg(aarch64_unknown_linux_musl)");
        println!("cargo:rustc-check-cfg=cfg(cpu_jitter_entropy)");
        println!("cargo:rustc-check-cfg=cfg(i686_pc_windows_msvc)");
        println!("cargo:rustc-check-cfg=cfg(i686_unknown_linux_gnu)");
        println!("cargo:rustc-check-cfg=cfg(riscv64gc_unknown_linux_gnu)");
        println!("cargo:rustc-check-cfg=cfg(x86_64_apple_darwin)");
        println!("cargo:rustc-check-cfg=cfg(x86_64_pc_windows_gnu)");
        println!("cargo:rustc-check-cfg=cfg(x86_64_pc_windows_msvc)");
        println!("cargo:rustc-check-cfg=cfg(x86_64_unknown_linux_gnu)");
        println!("cargo:rustc-check-cfg=cfg(x86_64_unknown_linux_musl)");
        println!("cargo:rustc-check-cfg=cfg(universal)");
    }
}

fn is_crt_static() -> bool {
    let features = cargo_env("CARGO_CFG_TARGET_FEATURE");
    features.contains("crt-static")
}

#[cfg(any(feature = "bindgen", feature = "fips"))]
fn handle_bindgen(manifest_dir: &Path, prefix: &Option<String>) -> bool {
    if internal_bindgen_supported() && !is_external_bindgen_requested().unwrap_or(false) {
        emit_warning(format!(
            "Generating bindings - internal bindgen. Platform: {}",
            effective_target()
        ));
        let gen_bindings_path = out_dir().join("bindings.rs");
        generate_bindings(manifest_dir, prefix, &gen_bindings_path);
        use_out_dir_bindings();
        true
    } else {
        false
    }
}

#[cfg(not(any(feature = "bindgen", feature = "fips")))]
fn handle_bindgen(_manifest_dir: &Path, _prefix: &Option<String>) -> bool {
    false
}

/// Uses `CARGO_MANIFEST_DIR` verbatim (symlinks unresolved) on non-Windows hosts.
/// cc-rs derives object names by stripping the raw `CARGO_MANIFEST_DIR` prefix before
/// hashing each source's dirname; symlink-resolved paths defeat that strip, embedding
/// the absolute build path in archive member names and making the library
/// non-reproducible. Windows canonicalizes and shortens to 8.3 form for `MAX_PATH`.
fn manifest_dir() -> PathBuf {
    #[cfg(not(windows))]
    if let Some(dir) = std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from) {
        if dir.is_absolute() {
            return dir;
        }
    }
    let manifest_dir = dunce::canonicalize(current_dir())
        .expect("failed to canonicalize current directory for CARGO_MANIFEST_DIR");
    #[cfg(windows)]
    let manifest_dir = to_short_path(&manifest_dir);
    manifest_dir
}

/// Links the startup FIPS-mode self-check for the system-library FIPS path.
pub(crate) fn link_fips_runtime_check(
    manifest_dir: &Path,
    include_dir: &Path,
) -> Result<(), String> {
    let source = manifest_dir.join("builder").join("fips_runtime_check.c");
    if !source.is_file() {
        return Err(format!(
            "FIPS runtime check source missing: {}",
            source.display()
        ));
    }
    println!("cargo:rerun-if-changed={}", source.display());

    let mut cc_build = cc::Build::default();
    cc_build
        .file(&source)
        .warnings(false)
        // We emit the link directives ourselves (with +whole-archive), so
        // suppress cc-rs's automatic emission.
        .cargo_metadata(false)
        // Silence cc-rs's `ar cqD` probe, which Apple's `ar` rejects (and
        // cc-rs leaks as warnings before retrying). Real compile errors still
        // surface from the build-time probe in verify_fips_install().
        .cargo_warnings(false)
        .include(include_dir);

    let lib_name = "aws_lc_fips_runtime_check";
    cc_build.compile(lib_name);

    // Keep the constructor object in the final link.
    println!("cargo:rustc-link-search=native={}", out_dir().display());
    println!("cargo:rustc-link-lib=static:+whole-archive={lib_name}");
    Ok(())
}

#[cfg(not(test))]
fn main() {
    initialize();
    prepare_cargo_cfg();

    let manifest_dir = manifest_dir();

    let prefix = (!is_no_prefix()).then(prefix_string);

    let builder = get_builder(&prefix, &manifest_dir, &out_dir());
    emit_warning(format!("Building with: {}", builder.name()));
    emit_warning(format!("Symbol Prefix: {prefix:?}"));

    builder.check_dependencies().unwrap();

    #[allow(unused_assignments)]
    let mut bindings_available = false;
    emit_warning(format!("Target platform: '{}'", target()));
    if is_pregenerating_bindings() {
        #[cfg(any(feature = "bindgen", feature = "fips"))]
        {
            let src_bindings_path = Path::new(&manifest_dir)
                .join("src")
                .join(format!("{}.rs", target_platform_prefix("crypto")));
            if is_external_bindgen_requested().unwrap_or(false) {
                // External bindgen can pregenerate the src bindings too;
                // previously an always-firing assert made this dead code.
                invoke_external_bindgen(&manifest_dir, &prefix, &src_bindings_path).unwrap();
            } else {
                generate_src_bindings(&manifest_dir, &prefix, &src_bindings_path);
            }
            bindings_available = true;
        }
    } else if is_bindgen_required() {
        emit_warning("######");
        emit_warning(
            "If bindgen is unable to locate a header file, use the \
            BINDGEN_EXTRA_CLANG_ARGS environment variable to specify additional include paths.",
        );
        emit_warning(
            "See: https://github.com/rust-lang/rust-bindgen?tab=readme-ov-file#environment-variables",
        );
        emit_warning("######");
        let aws_lc_crypto_dir = Path::new(&manifest_dir).join("aws-lc").join("crypto");
        if !aws_lc_crypto_dir.exists() {
            emit_warning("######");
            emit_warning("###### WARNING: MISSING GIT SUBMODULE ######");
            emit_warning(format!(
                "  -- Did you initialize the repo's git submodules? Unable to find crypto directory: {}.",
                aws_lc_crypto_dir.display()
            ));
            emit_warning("  -- run 'git submodule update --init --recursive' to initialize.");
            emit_warning("######");
            emit_warning("######");
        }
        bindings_available = handle_bindgen(&manifest_dir, &prefix);
    } else {
        bindings_available = true;
    }

    if !bindings_available {
        if cfg!(feature = "ssl") {
            emit_warning(
                "External bindgen required, but external bindgen unable to produce SSL bindings.",
            );
        } else {
            let gen_bindings_path = out_dir().join("bindings.rs");
            let result = invoke_external_bindgen(&manifest_dir, &prefix, &gen_bindings_path);
            match result {
                Ok(()) => {
                    use_out_dir_bindings();
                    bindings_available = true;
                }
                Err(msg) => eprintln!("Failure invoking external bindgen! {msg}"),
            }
        }
    }

    assert!(
        bindings_available,
        "aws-lc-sys build failed. Please enable the 'bindgen' feature on aws-lc-rs or aws-lc-sys.\
        For more information, see the aws-lc-rs User Guide: https://aws.github.io/aws-lc-rs/index.html"
    );
    builder.build().unwrap();

    // After `build()`: the system-library builder selects its bindings there.
    emit_bindings_metadata(&manifest_dir);

    // Emitted unconditionally regardless of which builder ran: the OpenSSL
    // compatibility-conf macro list is a property of AWS-LC's API surface,
    // not of how it was built or located. The builder/ rerun trigger is
    // likewise common because every code path runs through this build script.
    println!("cargo:conf={}", OSSL_CONF_DEFINES.join(","));
    println!("cargo:rerun-if-changed=builder/");
}

/// Emits the shared post-build cargo metadata for source-based builders
/// (`CMake` and CC). This sets up include paths, exports library and
/// configuration names for downstream crates, and registers rerun triggers.
pub(crate) fn emit_source_build_metadata(manifest_dir: &Path, build_prefix: &Option<String>) {
    // Only aws-lc-fips-sys consumes the generated FIPS-version constant; a
    // FIPS-flavored aws-lc-sys build reports a module version of 0.
    if is_fips_crate() {
        system_library::emit_fips_version(&get_aws_lc_include_path(manifest_dir)).unwrap();
    }

    emit_system_libs_metadata();

    println!(
        "cargo:include={}",
        setup_include_paths(&out_dir(), manifest_dir).display()
    );

    // Derive the artifact names from `build_prefix`, not `prefix_string()`:
    // with `AWS_LC_SYS_NO_PREFIX` set the libraries are built unprefixed.
    println!(
        "cargo:libcrypto={}",
        OutputLib::Crypto.libname(build_prefix)
    );
    if cfg!(feature = "ssl") {
        println!("cargo:libssl={}", OutputLib::Ssl.libname(build_prefix));
    }

    // Watch only the trees that can affect the compiled library. Watching
    // all of `aws-lc/` made any change -- including unrelated files such as
    // LICENSE or docs -- rerun the build script, and the `cc` builder then
    // recompiled every translation unit. Keep this list in sync with
    // `CcBuilder::input_roots`, plus the additional inputs only the CMake
    // builder reads (its CMakeLists modules, libssl, FIPS tools).
    for path in [
        "aws-lc/crypto",
        "aws-lc/include",
        "aws-lc/third_party",
        "aws-lc/tests/compiler_features_tests",
        "aws-lc/CMakeLists.txt",
        "aws-lc/cmake",
        "aws-lc/ssl",
        "aws-lc/provider",
        "aws-lc/util/fipstools",
        "generated-include",
        "include",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
}

/// System libraries that AWS-LC itself requires, beyond its own artifacts.
///
/// The `-windows-gnu` match also covers `-windows-gnullvm` (same MinGW ABI).
fn required_system_libs(target: &str) -> Vec<&'static str> {
    let mut libs = Vec::new();

    // MinGW/GCC ignores `#pragma comment(lib, "bcrypt.lib")`, so we must
    // link explicitly. The upstream CMakeLists.txt forces _WIN32_WINNT_WIN7
    // for MINGW+GCC, activating the BCryptGenRandom codepath.
    // See: https://github.com/aws/aws-lc/pull/3239
    if target.contains("-windows-gnu") {
        libs.push("bcrypt");
    }

    libs
}

/// Links the system libraries AWS-LC needs and exports the same list as
/// `system_libs`, so the directives and the metadata cannot drift. Consumers
/// cannot infer these from the artifact paths, and Cargo only propagates our
/// directives to crates that link the sys crate's rlib.
pub(crate) fn emit_system_libs_metadata() {
    let libs = required_system_libs(&target());
    for lib in &libs {
        println!("cargo:rustc-link-lib={lib}");
    }
    println!("cargo:system_libs={}", libs.join(","));
}

/// Exports stable, absolute native-library locations for downstream build
/// scripts that need to compile additional C code against this AWS-LC build.
///
/// The artifact filenames are predicted from the target platform and link
/// kind, so a wrong prediction is possible on configurations we don't
/// exercise. If a predicted artifact is missing, the corresponding `*_path`
/// key is skipped (with a warning) rather than failing the build; the
/// `links-testing` crate asserts these exports are present for every
/// configuration covered by CI.
pub(crate) fn emit_source_library_metadata(
    lib_dir: &Path,
    output_lib_type: OutputLibType,
    build_prefix: &Option<String>,
) {
    println!("cargo:libdir={}", lib_dir.display());
    println!("cargo:link_kind={}", output_lib_type.rust_lib_type());

    let crypto_path =
        lib_dir.join(output_lib_type.library_filename(&OutputLib::Crypto.libname(build_prefix)));
    if crypto_path.is_file() {
        println!("cargo:libcrypto_path={}", crypto_path.display());
    } else {
        emit_warning(format!(
            "AWS-LC libcrypto artifact not found: {}; not exporting libcrypto_path",
            crypto_path.display()
        ));
    }

    if cfg!(feature = "ssl") {
        let ssl_path =
            lib_dir.join(output_lib_type.library_filename(&OutputLib::Ssl.libname(build_prefix)));
        if ssl_path.is_file() {
            println!("cargo:libssl_path={}", ssl_path.display());
        } else {
            emit_warning(format!(
                "AWS-LC libssl artifact not found: {}; not exporting libssl_path",
                ssl_path.display()
            ));
        }
    }
}

/// Merge a nested include directory, keeping the header from the first include path.
fn copy_include_dir(source: &Path, target: &Path) -> std::io::Result<()> {
    copy_include_dir_inner(source, target, &mut Vec::new())
}

fn copy_include_dir_inner(
    source: &Path,
    target: &Path,
    ancestors: &mut Vec<PathBuf>,
) -> std::io::Result<()> {
    // Installed include trees can contain symlinks to both headers and
    // directories; follow them, but refuse ancestor cycles instead of
    // recursing until the stack overflows.
    let canonical = source.canonicalize()?;
    if ancestors.contains(&canonical) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "include directory cycle detected at {} (via {})",
                source.display(),
                ancestors
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" -> ")
            ),
        ));
    }
    ancestors.push(canonical);
    let result = copy_include_dir_contents(source, target, ancestors);
    ancestors.pop();
    result
}

fn copy_include_dir_contents(
    source: &Path,
    target: &Path,
    ancestors: &mut Vec<PathBuf>,
) -> std::io::Result<()> {
    std::fs::create_dir_all(target)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let source = entry.path();
        let target = target.join(entry.file_name());
        if std::fs::metadata(&source)?.is_dir() {
            copy_include_dir_inner(&source, &target, ancestors)?;
        } else if !target.try_exists()? {
            // Hardlink when possible (headers are read-only inputs);
            // fall back to a copy across filesystems.
            if std::fs::hard_link(&source, &target).is_err() {
                std::fs::copy(&source, &target)?;
            }
        }
    }
    Ok(())
}

fn setup_include_paths(out_dir: &Path, manifest_dir: &Path) -> PathBuf {
    let mut include_paths = vec![
        get_rust_include_path(manifest_dir),
        get_generated_include_path(manifest_dir),
        get_aws_lc_include_path(manifest_dir),
    ];

    if let Some(extra_paths) = get_env_includes_path() {
        include_paths.extend(extra_paths);
    }

    let include_dir = out_dir.join("include");
    std::fs::create_dir_all(&include_dir)
        .unwrap_or_else(|e| panic!("Failed to create {}: {e}", include_dir.display()));

    // iterate over all the include paths and copy them into the final output.
    // Read errors are loud failures, not silently dropped entries: a
    // missing header surfaces here with its path instead of as a cryptic
    // C compile error later.
    for path in include_paths {
        let entries = std::fs::read_dir(&path)
            .unwrap_or_else(|e| panic!("Failed to read include dir {}: {e}", path.display()));
        for child in entries {
            let child =
                child.unwrap_or_else(|e| panic!("Failed to read entry in {}: {e}", path.display()));
            if child.path().is_file() {
                copy_writable(&child.path(), &include_dir.join(child.file_name())).unwrap_or_else(
                    |e| {
                        panic!(
                            "Failed to copy include file {}: {e}",
                            child.path().display()
                        )
                    },
                );
                continue;
            }

            copy_include_dir(&child.path(), &include_dir.join(child.file_name())).unwrap_or_else(
                |e| {
                    panic!(
                        "Failed to copy include directory {}: {e}",
                        child.path().display()
                    )
                },
            );
        }
    }

    include_dir
}

#[derive(Default)]
#[allow(dead_code)]
pub(crate) struct BindingOptions {
    pub build_prefix: Option<String>,
    pub include_ssl: bool,
    pub disable_prelude: bool,
}

impl Debug for BindingOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindingOptions")
            .field("build_prefix", &self.build_prefix)
            .field("include_ssl", &self.include_ssl)
            .field("disable_prelude", &self.disable_prelude)
            .finish()
    }
}

fn verify_bindgen() -> Result<(), String> {
    if !is_external_bindgen_requested().unwrap_or(true) {
        return Err("external bindgen usage prevented by SYS_EXTERNAL_BINDGEN=0".to_string());
    }

    let result = execute_command("bindgen".as_ref(), &["--version".as_ref()]);
    if !result.status {
        if result.executed {
            eprintln!(
                "bindgen-cli exited with an error status:\nSTDOUT: {}\n\nSTDERR: {}",
                result.stdout, result.stderr
            );
        } else {
            eprintln!(
                "Consider installing the bindgen-cli: \
            `cargo install --force --locked bindgen-cli`\
            \n\
            See our User Guide for more information about bindgen:\
            https://aws.github.io/aws-lc-rs/index.html"
            );
        }
        return Err("External bindgen command failed.".to_string());
    }
    // Parse the first `X.Y.Z` token in `bindgen --version` output
    // strictly: an unparseable version must not silently become 0.0.0
    // (previous behavior) and pass as merely "too old".
    let version_token = result
        .stdout
        .split_whitespace()
        .find(|token| {
            let parts: Vec<&str> = token
                .trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.')
                .split('.')
                .collect();
            parts.len() == 3 && parts.iter().all(|p| p.parse::<u32>().is_ok())
        })
        .ok_or_else(|| {
            format!(
                "Could not parse a version (expected X.Y.Z) from `bindgen --version` output: {:?}",
                result.stdout
            )
        })?;
    let version_parts: Vec<u32> = version_token
        .trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.')
        .split('.')
        .map(|p| p.parse::<u32>().expect("version token pre-validated"))
        .collect();
    let (major_version, minor_version, patch_version) =
        (version_parts[0], version_parts[1], version_parts[2]);
    // We currently expect to support all bindgen versions >= 0.69.5.
    // Older versions now fail closed instead of only printing a note;
    // set AWS_LC_SYS_ALLOW_OLD_BINDGEN=1 to keep the previous behavior.
    let allow_old = env_crate_var_to_bool("ALLOW_OLD_BINDGEN").unwrap_or(false);
    if major_version == 0
        && (minor_version < 69 || (minor_version == 69 && patch_version < 5))
        && !allow_old
    {
        return Err(format!(
            "bindgen-cli version {major_version}.{minor_version}.{patch_version} is too old \
             (requires >= 0.69.5). Consider upgrading: \
             `cargo install --force --locked bindgen-cli`. \
             See https://aws.github.io/aws-lc-rs/index.html . \
             To proceed anyway, set {}=1.",
            crate_env_var_name("ALLOW_OLD_BINDGEN")
        ));
    }
    Ok(())
}

const PRELUDE: &str = r"
#![allow(
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::default_trait_access,
    clippy::doc_markdown,
    clippy::must_use_candidate,
    clippy::possible_missing_else,
    clippy::ptr_as_ptr,
    clippy::ptr_offset_with_cast,
    clippy::pub_underscore_fields,
    clippy::semicolon_if_nothing_returned,
    clippy::too_many_lines,
    clippy::unreadable_literal,
    clippy::used_underscore_binding,
    clippy::useless_transmute,
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unpredictable_function_pointer_comparisons,
    unused_imports
)]
";

fn invoke_external_bindgen(
    manifest_dir: &Path,
    prefix: &Option<String>,
    gen_bindings_path: &Path,
) -> Result<(), String> {
    verify_bindgen()?;

    emit_warning(format!(
        "Generating bindings - external bindgen. Platform: {}",
        effective_target()
    ));

    let _guard_target = EnvGuard::new("TARGET", effective_target());

    let options = BindingOptions {
        // We collect the symbols w/o the prefix added
        build_prefix: None,
        include_ssl: false,
        disable_prelude: true,
    };

    let clang_args = prepare_clang_args(manifest_dir, &options);
    let header = get_rust_include_path(manifest_dir)
        .join("rust_wrapper.h")
        .display()
        .to_string();

    let sym_prefix: String;
    let mut bindgen_params = vec![];
    if let Some(prefix_str) = prefix {
        sym_prefix = if target_os().to_lowercase() == "macos"
            || target_os().to_lowercase() == "ios"
            || target_os().to_lowercase() == "tvos"
            || (target_os().to_lowercase() == "windows" && target_arch() == "x86")
        {
            format!("_{prefix_str}_")
        } else {
            format!("{prefix_str}_")
        };
        bindgen_params.extend(vec!["--prefix-link-name", sym_prefix.as_str()]);
    }

    // These flags needs to be kept in sync with the setup in bindgen::prepare_bindings_builder
    // If `bindgen-cli` makes backwards incompatible changes, we will update the parameters below
    // to conform with the most recent release. We will guide consumers to likewise use the
    // latest version of bindgen-cli.
    let output_path = gen_bindings_path.to_string_lossy().into_owned();
    bindgen_params.extend(vec![
        "--allowlist-file",
        r".*(/|\\)openssl((/|\\)[^/\\]+)+\.h",
        "--allowlist-file",
        r".*(/|\\)rust_wrapper\.h",
        "--rustified-enum",
        r"point_conversion_form_t",
        "--default-macro-constant-type",
        r"signed",
        "--with-derive-default",
        "--with-derive-partialeq",
        "--with-derive-eq",
        "--raw-line",
        COPYRIGHT,
        "--generate",
        "functions,types,vars,methods,constructors,destructors",
        header.as_str(),
        "--rust-target",
        r"1.71",
        "--output",
        output_path.as_str(),
        "--formatter",
        r"rustfmt",
    ]);
    if !options.disable_prelude {
        bindgen_params.extend(["--raw-line", PRELUDE]);
    }
    bindgen_params.push("--");

    for x in &clang_args {
        bindgen_params.push(x.as_str());
    }
    let cmd_params: Vec<OsString> = bindgen_params.iter().map(OsString::from).collect();
    let cmd_params: Vec<&OsStr> = cmd_params.iter().map(OsString::as_os_str).collect();

    let result = execute_command("bindgen".as_ref(), cmd_params.as_ref());
    if !result.status {
        return Err(format!(
            "\n\n\
            bindgen-PARAMS: {}\n\
            bindgen-STDOUT: {}\n\
            bindgen-STDERR: {}",
            bindgen_params.join(" "),
            result.stdout.as_ref(),
            result.stderr.as_ref()
        ));
    }
    let bindings = std::fs::read_to_string(gen_bindings_path)
        .map_err(|err| format!("Unable to read generated bindings: {err}"))?;
    let bindings = fix_va_list_args(&bindings, &effective_target());
    assert_generated_defaults_valid(&bindings);
    std::fs::write(gen_bindings_path, strip_binding_link_prefixes(&bindings))
        .map_err(|err| format!("Unable to write normalized bindings: {err}"))?;
    Ok(())
}

fn add_header_include_path(args: &mut Vec<String>, path: String) {
    args.push("-I".to_string());
    args.push(path);
}

fn prepare_clang_args(manifest_dir: &Path, options: &BindingOptions) -> Vec<String> {
    let mut clang_args: Vec<String> = Vec::new();

    add_header_include_path(
        &mut clang_args,
        get_rust_include_path(manifest_dir).display().to_string(),
    );

    if options.build_prefix.is_some() {
        // NOTE: It's possible that the prefix embedded in the header files doesn't match the prefix
        // specified. This only happens when the version number as changed in Cargo.toml, but the
        // new headers have not yet been generated.
        add_header_include_path(
            &mut clang_args,
            get_generated_include_path(manifest_dir)
                .display()
                .to_string(),
        );
    }

    add_header_include_path(
        &mut clang_args,
        get_aws_lc_include_path(manifest_dir).display().to_string(),
    );

    if let Some(include_paths) = get_env_includes_path() {
        for path in include_paths {
            add_header_include_path(&mut clang_args, path.display().to_string());
        }
    }

    clang_args
}

const COPYRIGHT: &str = r"
// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC
";

// =============================================================================
// Tests - run via: rustc --test builder/main.rs --edition 2021 -o /tmp/builder_test && /tmp/builder_test
// Or via the Makefile target: make test-builder
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn universal_bindings_require_64bit_lp64_targets() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
            "aarch64-apple-darwin",
            "aarch64-linux-android",
            "riscv64gc-unknown-linux-gnu",
        ] {
            assert!(universal_bindings_supported(target), "{target}");
        }
        for target in [
            "i686-unknown-linux-gnu",
            "i686-pc-windows-msvc",
            "x86_64-pc-windows-msvc", // LLP64
            "x86_64-pc-windows-gnu",  // LLP64
            "armv7-unknown-linux-gnueabihf",
            "wasm32-unknown-unknown",
        ] {
            assert!(!universal_bindings_supported(target), "{target}");
        }
    }

    #[test]
    fn no_asm_is_allowed_only_for_unoptimized_or_size_optimized_builds() {
        for opt_level in ["0", "s", "z"] {
            assert!(no_asm_allowed(opt_level), "opt-level {opt_level}");
        }
        for opt_level in ["1", "2", "3"] {
            assert!(!no_asm_allowed(opt_level), "opt-level {opt_level}");
        }
    }

    #[test]
    fn include_directory_merge_preserves_earlier_headers_and_empty_directories() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first");
        let later = temp.path().join("later");
        let output = temp.path().join("out");
        std::fs::create_dir_all(first.join("nested/empty")).unwrap();
        std::fs::create_dir_all(later.join("nested")).unwrap();
        std::fs::write(first.join("nested/shared.h"), "first").unwrap();
        std::fs::write(later.join("nested/shared.h"), "later").unwrap();
        std::fs::write(later.join("new.h"), "new").unwrap();

        super::copy_include_dir(&first, &output).unwrap();
        super::copy_include_dir(&later, &output).unwrap();

        assert_eq!(
            std::fs::read(output.join("nested/shared.h")).unwrap(),
            b"first"
        );
        assert_eq!(std::fs::read(output.join("new.h")).unwrap(), b"new");
        assert!(output.join("nested/empty").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn include_directory_follows_links_to_headers_and_directories() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let external = temp.path().join("external");
        let output = temp.path().join("out");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&external).unwrap();
        std::fs::write(external.join("header.h"), "header").unwrap();
        std::os::unix::fs::symlink(&external, source.join("linked_dir")).unwrap();
        std::os::unix::fs::symlink(external.join("header.h"), source.join("linked.h")).unwrap();

        super::copy_include_dir(&source, &output).unwrap();
        assert_eq!(
            std::fs::read(output.join("linked_dir/header.h")).unwrap(),
            b"header"
        );
        assert_eq!(std::fs::read(output.join("linked.h")).unwrap(), b"header");
    }

    #[test]
    fn test_crate_tool_override_uses_only_active_build_kind() {
        let _lock = ENV_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _target = EnvGuard::new("TARGET", "aarch64-unknown-linux-gnu");
        let _pkg = EnvGuard::new("CARGO_PKG_NAME", "aws-lc-fips-sys");
        let _base = EnvGuard::new("AWS_LC_FIPS_SYS_CXX", "base");
        let _native = EnvGuard::new("AWS_LC_FIPS_SYS_HOST_CXX", "native");
        let _cross = EnvGuard::new("AWS_LC_FIPS_SYS_TARGET_CXX", "cross");
        let _specific = EnvGuard::new(
            "AWS_LC_FIPS_SYS_TARGET_CXX_aarch64_unknown_linux_gnu",
            "specific",
        );
        let _native_specific =
            EnvGuard::remove("AWS_LC_FIPS_SYS_HOST_CXX_aarch64_unknown_linux_gnu");
        let _plain_specific = EnvGuard::remove("AWS_LC_FIPS_SYS_CXX_aarch64_unknown_linux_gnu");
        for (host, expected) in [
            ("aarch64-unknown-linux-gnu", "native"),
            ("x86_64-unknown-linux-gnu", "specific"),
        ] {
            let _host = EnvGuard::new("HOST", host);
            assert_eq!(crate_tool_override("CXX").as_deref(), Some(expected));
        }
    }

    #[test]
    fn test_crate_tool_override_prefers_target_specific() {
        let _lock = ENV_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _target = EnvGuard::new("TARGET", "aarch64-unknown-linux-gnu");
        let _host = EnvGuard::new("HOST", "aarch64-unknown-linux-gnu");
        let _pkg = EnvGuard::new("CARGO_PKG_NAME", "aws-lc-sys");
        let _plain = EnvGuard::new("AWS_LC_SYS_CC", "plain");
        let _kind = EnvGuard::new("AWS_LC_SYS_HOST_CC", "kind");
        let _target_specific =
            EnvGuard::new("AWS_LC_SYS_CC_aarch64_unknown_linux_gnu", "target-specific");
        let _kind_target_specific =
            EnvGuard::remove("AWS_LC_SYS_HOST_CC_aarch64_unknown_linux_gnu");
        assert_eq!(
            crate_tool_override("CC").as_deref(),
            Some("target-specific"),
            "a target-specific override must beat the build-kind one"
        );

        let _kind_target_specific = EnvGuard::new(
            "AWS_LC_SYS_HOST_CC_aarch64_unknown_linux_gnu",
            "kind-target-specific",
        );
        assert_eq!(
            crate_tool_override("CC").as_deref(),
            Some("kind-target-specific")
        );
    }

    // -------------------------------------------------------------------------
    // parse_to_bool tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_parse_to_bool_true_values() {
        assert_eq!(parse_to_bool("1"), Some(true));
        assert_eq!(parse_to_bool("2"), Some(true));
        assert_eq!(parse_to_bool("9"), Some(true));
        assert_eq!(parse_to_bool("ON"), Some(true));
        assert_eq!(parse_to_bool("on"), Some(true));
        assert_eq!(parse_to_bool("On"), Some(true));
        assert_eq!(parse_to_bool("YES"), Some(true));
        assert_eq!(parse_to_bool("yes"), Some(true));
        assert_eq!(parse_to_bool("TRUE"), Some(true));
        assert_eq!(parse_to_bool("true"), Some(true));
        assert_eq!(parse_to_bool("y"), Some(true));
        assert_eq!(parse_to_bool("Y"), Some(true));
        assert_eq!(parse_to_bool("t"), Some(true));
        assert_eq!(parse_to_bool("T"), Some(true));
    }

    #[test]
    fn test_parse_to_bool_false_values() {
        assert_eq!(parse_to_bool("0"), Some(false));
        assert_eq!(parse_to_bool("OFF"), Some(false));
        assert_eq!(parse_to_bool("off"), Some(false));
        assert_eq!(parse_to_bool("NO"), Some(false));
        assert_eq!(parse_to_bool("no"), Some(false));
        assert_eq!(parse_to_bool("FALSE"), Some(false));
        assert_eq!(parse_to_bool("false"), Some(false));
        assert_eq!(parse_to_bool("n"), Some(false));
        assert_eq!(parse_to_bool("N"), Some(false));
        assert_eq!(parse_to_bool("f"), Some(false));
        assert_eq!(parse_to_bool("F"), Some(false));
    }

    #[test]
    fn test_parse_to_bool_none_values() {
        // Empty/whitespace values mean "unset" (e.g. `VAR=` in a shell).
        assert_eq!(parse_to_bool(""), None);
        assert_eq!(parse_to_bool("   "), None);
    }

    #[test]
    #[should_panic(expected = "Invalid boolean value")]
    fn test_parse_to_bool_rejects_garbage() {
        // A set-but-unparseable value must fail closed, not silently
        // become unset/false at `unwrap_or(false)` call sites.
        let _ = parse_to_bool("maybe");
    }

    #[test]
    #[should_panic(expected = "Invalid boolean value")]
    fn test_parse_to_bool_rejects_invalid() {
        let _ = parse_to_bool("invalid");
    }

    #[test]
    fn test_parse_to_bool_rejects_prefix_typos() {
        // Prefix matching previously accepted all of these silently.
        for typo in [
            "flase",
            "foo",
            "treu",
            "typo",
            "2junk",
            "yesplease",
            "never",
            "enable",
        ] {
            let result = std::panic::catch_unwind(|| parse_to_bool(typo));
            assert!(result.is_err(), "{typo:?} must be rejected");
        }
    }

    #[test]
    fn test_sanitizer_builder_conflict_includes_asan_feature() {
        assert!(sanitizer_builder_conflict(Some("asan"), false, Some(false)));
        assert!(sanitizer_builder_conflict(None, true, Some(false)));
        assert!(sanitizer_builder_conflict(Some("msan"), true, Some(false)));
        assert!(!sanitizer_builder_conflict(None, true, Some(true)));
        assert!(!sanitizer_builder_conflict(None, false, Some(false)));
        assert!(!sanitizer_builder_conflict(Some("tsan"), false, None));
    }

    #[test]
    fn test_split_flag_tokens_respects_quotes() {
        assert_eq!(
            split_flag_tokens("-O2 -DNAME=\"a b\" -Wall 'x y' plain"),
            ["-O2", "-DNAME=\"a b\"", "-Wall", "'x y'", "plain"]
        );
        assert_eq!(split_flag_tokens(""), Vec::<String>::new());
        assert_eq!(split_flag_tokens("  -O0  "), ["-O0"]);
    }

    // -------------------------------------------------------------------------
    // required_system_libs tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_required_system_libs_mingw_targets_need_bcrypt() {
        for target in [
            "x86_64-pc-windows-gnu",
            "i686-pc-windows-gnu",
            // gnullvm shares the MinGW ABI, and the substring match covers it.
            "aarch64-pc-windows-gnullvm",
        ] {
            assert_eq!(
                required_system_libs(target),
                ["bcrypt"],
                "expected bcrypt for {target}"
            );
        }
    }

    #[test]
    fn test_required_system_libs_empty_elsewhere() {
        for target in [
            // MSVC gets bcrypt via `#pragma comment(lib, ...)`.
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
            "aarch64-apple-darwin",
            // Must not be confused by the unrelated `-gnu` environment.
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-musl",
            "aarch64-linux-android",
        ] {
            assert!(
                required_system_libs(target).is_empty(),
                "unexpected system libs for {target}: {:?}",
                required_system_libs(target)
            );
        }
    }

    // -------------------------------------------------------------------------
    // OutputLib tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_output_lib_crypto_libname_with_prefix() {
        let prefix = Some("test_prefix".to_string());
        let name = OutputLib::Crypto.libname(&prefix);
        assert_eq!(name, "test_prefix_crypto");
    }

    #[test]
    fn test_output_lib_crypto_libname_without_prefix() {
        let name = OutputLib::Crypto.libname(&None);
        assert_eq!(name, "crypto");
    }

    #[test]
    fn test_output_lib_ssl_libname_with_prefix() {
        let prefix = Some("my_prefix".to_string());
        let name = OutputLib::Ssl.libname(&prefix);
        assert_eq!(name, "my_prefix_ssl");
    }

    #[test]
    fn test_output_lib_ssl_libname_without_prefix() {
        let name = OutputLib::Ssl.libname(&None);
        assert_eq!(name, "ssl");
    }

    // -------------------------------------------------------------------------
    // OutputLibType tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_output_lib_type_rust_lib_type() {
        assert_eq!(OutputLibType::Static.rust_lib_type(), "static");
        assert_eq!(OutputLibType::Dynamic.rust_lib_type(), "dylib");
    }

    // -------------------------------------------------------------------------
    // Version/Prefix tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_version_constant_exists() {
        assert!(!VERSION.is_empty(), "VERSION should not be empty");
    }

    // -------------------------------------------------------------------------
    // is_lto_flag tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_is_lto_flag() {
        assert!(is_lto_flag("-flto"));
        assert!(is_lto_flag("-flto=thin"));
        assert!(is_lto_flag("-flto=full"));
        assert!(is_lto_flag("-flto=auto"));
        assert!(is_lto_flag("-flto=4"));
        assert!(is_lto_flag("-ffat-lto-objects"));
        assert!(is_lto_flag("-fno-fat-lto-objects"));
        assert!(is_lto_flag("/GL"));
        assert!(is_lto_flag("/GL-"));
        assert!(is_lto_flag("/LTCG"));
        assert!(is_lto_flag("/LTCG:incremental"));

        assert!(!is_lto_flag("-O3"));
        assert!(!is_lto_flag("-march=native"));
        assert!(!is_lto_flag("-ffunction-sections"));
        assert!(!is_lto_flag("-fdata-sections"));
        assert!(!is_lto_flag("-fuse-ld=lld"));
    }

    // -------------------------------------------------------------------------
    // filter_ld_library_path tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_filter_ld_library_path_removes_sysroot_entries() {
        let temp = tempfile::tempdir().unwrap();
        let sysroot = temp.path().join("sysroots").join("x86_64-pokysdk-linux");
        let sdk_bin = sysroot.join("usr").join("bin");
        let sdk_lib = sysroot.join("lib");
        let sdk_usr_lib = sysroot.join("usr").join("lib");
        let outside = temp.path().join("target").join("debug").join("deps");
        for dir in [&sdk_bin, &sdk_lib, &sdk_usr_lib, &outside] {
            std::fs::create_dir_all(dir).unwrap();
        }

        // The Yocto cargo wrapper writes `$bindir/../../lib`-style entries.
        let ld_library_path = env::join_paths([
            outside.clone(),
            sdk_usr_lib,
            sdk_bin.join("..").join("..").join("lib"),
            PathBuf::from("/nonexistent/lib"),
        ])
        .unwrap();

        let filtered = filter_ld_library_path(&ld_library_path, &sysroot).unwrap();
        assert_eq!(
            env::split_paths(&filtered).collect::<Vec<_>>(),
            vec![outside, PathBuf::from("/nonexistent/lib")]
        );
    }

    #[test]
    fn test_filter_ld_library_path_all_removed() {
        let temp = tempfile::tempdir().unwrap();
        let sdk_lib = temp.path().join("lib");
        std::fs::create_dir_all(&sdk_lib).unwrap();

        let filtered = filter_ld_library_path(sdk_lib.as_os_str(), temp.path()).unwrap();
        assert!(filtered.is_empty());
    }

    #[test]
    fn test_filter_ld_library_path_unchanged() {
        let sysroot = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        assert_eq!(
            filter_ld_library_path(other.path().as_os_str(), sysroot.path()),
            None
        );
        // A sysroot sharing a string prefix is not a parent directory.
        let sibling = PathBuf::from(format!("{}-other", sysroot.path().display()));
        std::fs::create_dir_all(&sibling).unwrap();
        let result = filter_ld_library_path(sibling.as_os_str(), sysroot.path());
        std::fs::remove_dir_all(&sibling).unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn test_filter_ld_library_path_missing_sysroot() {
        assert_eq!(
            filter_ld_library_path(OsStr::new("/usr/lib"), Path::new("/nonexistent/sysroot")),
            None
        );
    }
}
