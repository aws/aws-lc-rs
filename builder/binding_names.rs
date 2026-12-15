// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

pub(crate) fn strip_binding_link_prefixes(bindings: &str) -> String {
    // Bindgen emits LLVM's \u{1} escape to suppress symbol mangling, which
    // Cranelift does not support. Drop it (and any explicit platform underscore)
    // so the backend applies platform mangling itself. Only AWS-LC symbols are
    // rewritten; unrelated asm aliases may need verbatim names.
    //
    // Text rewrite rather than `ParseCallbacks`: bindgen adds the escape after
    // all callbacks run, and `bindgen-cli` has no hook. Matching from '[' covers
    // both rustfmt's `#[...]` and the unformatted `# [...]`.
    bindings
        .replace(r#"[link_name = "\u{1}_aws_lc_"#, r#"[link_name = "aws_lc_"#)
        .replace(r#"[link_name = "\u{1}aws_lc_"#, r#"[link_name = "aws_lc_"#)
}

/// Rewrites by-value `va_list` parameters to `*mut va_list` for targets
/// whose `va_list` is an array type (AArch64 Linux/glibc/musl/Android),
/// where C decays the array parameter to a pointer. Bindgen emits the
/// array type by value there, which is ABI-mismatched -- the
/// `improper_ctypes` lint that would flag it is no longer suppressed, so
/// generated bindings must be correct instead. Targets where `va_list`
/// is already a pointer type (Windows, Darwin `__builtin_va_list`, i686,
/// RISC-V) or already expanded to `*mut __va_list_tag` (x86_64 SysV) are
/// left untouched.
pub(crate) fn fix_va_list_args(bindings: &str, target: &str) -> String {
    let is_aarch64_linux =
        target.starts_with("aarch64-") && (target.contains("linux") || target.contains("android"));
    if !is_aarch64_linux {
        return bindings.to_string();
    }
    // Any parameter name, not just `args`: `ap: va_list` in a future
    // function must be fixed too. Only parameter positions match
    // `: va_list` (type aliases use `= va_list`, already-pointer
    // parameters are `: *mut va_list` and cannot match).
    bindings
        .replace(": va_list", ": *mut va_list")
        .replace(" : va_list", " : *mut va_list")
}

/// Finds manual `impl Default for T` blocks in generated bindings whose
/// all-zero representation is not valid for some field. Bindgen's manual
/// `Default` impls zero the struct with `write_bytes(0)` + `assume_init`,
/// which is unsound for fields whose zero bit pattern is invalid
/// (`bool`, bare function pointers) — including when reached indirectly
/// through type aliases, arrays, unions, or nested structs (a nested
/// struct's *derived* `Default` would default a `bool` field to `false`,
/// but a parent's manual zeroing makes it `0`, which is invalid).
/// Pointers, integers, `Option<fn>`, and arrays/structs of zero-valid
/// types are valid. Derived `Default` impls are not checked (the derive
/// only compiles when every field is itself `Default`).
/// Returns `Struct.field: Type` descriptions; empty is good.
pub(crate) fn default_impls_with_invalid_zero_fields(bindings: &str) -> Vec<String> {
    use std::collections::{HashMap, HashSet};

    // Struct/union name -> field types; alias name -> target type text.
    let mut structs: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut aliases: HashMap<String, String> = HashMap::new();

    fn parse_field(
        structs: &mut HashMap<String, Vec<(String, String)>>,
        entry_name: &str,
        field_text: &str,
    ) {
        let Some(field) = field_text.trim().strip_prefix("pub ") else {
            return;
        };
        if let Some((field_name, ty)) = field.split_once(':') {
            let ty = ty.trim().trim_end_matches([',', ';']).trim();
            structs
                .get_mut(entry_name)
                .expect("struct entry inserted above")
                .push((field_name.trim().to_string(), ty.to_string()));
        }
    }

    let mut current: Option<String> = None;
    for line in bindings.lines() {
        let trimmed = line.trim();
        // Type aliases: `pub type NAME = TARGET;`
        if let Some(rest) = trimmed.strip_prefix("pub type ") {
            if let Some((name, target)) = rest.split_once('=') {
                aliases.insert(
                    name.trim().to_string(),
                    target.trim().trim_end_matches(';').trim().to_string(),
                );
            }
            continue;
        }
        let struct_rest = trimmed
            .strip_prefix("pub struct ")
            .or_else(|| trimmed.strip_prefix("pub union "));
        if let Some(rest) = struct_rest {
            let name = rest
                .split([' ', '{', '<'])
                .next()
                .unwrap_or("")
                .trim_end_matches('{')
                .trim()
                .to_string();
            if name.is_empty() {
                continue;
            }
            structs.entry(name.clone()).or_default();
            // One-line (unformatted TokenStream fallback) bodies:
            // `pub struct NAME { pub f: T; pub g: U; }` on a single line.
            if let Some(open) = trimmed.find('{') {
                if let Some(close) = trimmed.rfind('}') {
                    if close > open {
                        for field in trimmed[open + 1..close].split(';') {
                            parse_field(&mut structs, &name, field);
                        }
                        continue;
                    }
                }
            }
            current = Some(name);
            continue;
        }
        match &current {
            Some(name) => {
                if trimmed == "}" {
                    current = None;
                } else {
                    parse_field(&mut structs, &name.clone(), trimmed);
                }
            }
            None => {}
        }
    }

    fn type_is_invalid_zero(
        ty: &str,
        structs: &HashMap<String, Vec<(String, String)>>,
        aliases: &HashMap<String, String>,
        visited: &mut HashSet<String>,
    ) -> bool {
        let ty = ty.trim();
        // Pointers and `Option<…>` are zero-valid regardless of pointee.
        if ty.starts_with("*mut") || ty.starts_with("*const") {
            return false;
        }
        if ty.starts_with("Option<") || ty.starts_with("::std::option::Option<") {
            return false;
        }
        if ty == "bool" {
            return true;
        }
        if (ty.starts_with("fn(")
            || ty.starts_with("unsafe fn")
            || ty.starts_with("unsafe extern")
            || ty.starts_with("extern"))
            && !ty.contains("Option<")
        {
            return true;
        }
        // Arrays/slices: validity follows the element type.
        if let Some(inner) = ty.strip_prefix('[') {
            let element = inner
                .split(';')
                .next()
                .unwrap_or(inner)
                .trim_end_matches(']');
            return type_is_invalid_zero(element.trim(), structs, aliases, visited);
        }
        // Aliases resolve (cycle-guarded) to their target type.
        if let Some(target) = aliases.get(ty) {
            if !visited.insert(format!("alias:{ty}")) {
                return false;
            }
            let invalid = type_is_invalid_zero(target, structs, aliases, visited);
            visited.remove(&format!("alias:{ty}"));
            return invalid;
        }
        // Nested structs/unions: any invalid field poisons the parent.
        if let Some(fields) = structs.get(ty) {
            if !visited.insert(format!("struct:{ty}")) {
                return false;
            }
            let invalid = fields
                .iter()
                .any(|(_, field_ty)| type_is_invalid_zero(field_ty, structs, aliases, visited));
            visited.remove(&format!("struct:{ty}"));
            return invalid;
        }
        false
    }

    let mut invalid = Vec::new();
    for line in bindings.lines() {
        // Search within the line (not just at its start) so unformatted
        // TokenStream output with `impl Default for T` mid-line after a
        // one-line struct is still seen. Covers `impl Default for T`,
        // `impl ::std::default::Default for T`, and generic
        // `impl<T> Default for T<U>` forms.
        let Some(after_for) = line.split("Default for ").nth(1) else {
            continue;
        };
        let after_for = after_for.trim_start();
        let name = after_for
            .split([' ', '{', '<'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let Some(fields) = structs.get(&name) else {
            continue;
        };
        for (field, ty) in fields {
            let mut visited = HashSet::new();
            if type_is_invalid_zero(ty, &structs, &aliases, &mut visited) {
                invalid.push(format!("{name}.{field}: {ty}"));
            }
        }
    }
    invalid
}

/// Checks for the public declaration in bindgen output, formatted or unformatted.
pub(crate) fn declares_private_seed(bindings: &str) -> bool {
    bindings.contains("pub fn EVP_PKEY_get_private_seed(")
        || bindings.contains("pub fn EVP_PKEY_get_private_seed (")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fix_va_list_args_aarch64_linux() {
        let bindings = "pub fn BIO_vsnprintf(buf: *mut u8, args: va_list);";
        assert_eq!(
            fix_va_list_args(bindings, "aarch64-unknown-linux-gnu"),
            "pub fn BIO_vsnprintf(buf: *mut u8, args: *mut va_list);"
        );
        assert_eq!(
            fix_va_list_args(bindings, "aarch64-linux-android"),
            "pub fn BIO_vsnprintf(buf: *mut u8, args: *mut va_list);"
        );
        // Pointer-typed targets are left alone.
        for target in [
            "aarch64-apple-darwin",
            "aarch64-pc-windows-msvc",
            "x86_64-unknown-linux-gnu",
            "i686-unknown-linux-gnu",
        ] {
            assert_eq!(fix_va_list_args(bindings, target), bindings, "{target}");
        }
    }

    #[test]
    fn test_default_impls_with_invalid_zero_fields() {
        let valid = r#"
pub struct bio_method_st {
    pub type_: i32,
    pub write: ::std::option::Option<unsafe extern "C" fn()>,
    pub ctrl: *mut core::ffi::c_void,
}
impl Default for bio_method_st {
    fn default() -> Self { unsafe { core::mem::zeroed() } }
}
"#;
        assert!(default_impls_with_invalid_zero_fields(valid).is_empty());

        let invalid_bool = r#"
pub struct bad_st {
    pub enabled: bool,
    pub count: u32,
}
impl Default for bad_st {
    fn default() -> Self { unsafe { core::mem::zeroed() } }
}
"#;
        assert_eq!(
            default_impls_with_invalid_zero_fields(invalid_bool),
            ["bad_st.enabled: bool"]
        );

        let invalid_fn = r#"
pub struct bad_fn_st {
    pub callback: unsafe extern "C" fn(),
}
impl Default for bad_fn_st {
    fn default() -> Self { unsafe { core::mem::zeroed() } }
}
"#;
        assert_eq!(
            default_impls_with_invalid_zero_fields(invalid_fn),
            ["bad_fn_st.callback: unsafe extern \"C\" fn()"]
        );

        // Derived Default is not a manual zeroing impl: not flagged here
        // (the derive itself would fail to compile on invalid fields).
        let derived = r#"
#[derive(Debug, Default)]
pub struct derived_st {
    pub enabled: bool,
}
"#;
        assert!(default_impls_with_invalid_zero_fields(derived).is_empty());
    }

    #[test]
    fn test_default_checker_covers_aliases_arrays_unions_and_nesting() {
        // Alias to bool, array of bool, nested struct with derived
        // Default containing bool, and a union with a bare fn pointer
        // are all invalid under a manual zeroing Default on the parent.
        let indirect = r#"
pub type my_bool = bool;
pub struct inner_st {
    pub enabled: bool,
}
#[derive(Debug, Default)]
pub struct outer_st {
    pub inner: inner_st,
    pub flags: [bool; 4],
    pub mode: my_bool,
}
impl Default for outer_st {
    fn default() -> Self { unsafe { core::mem::zeroed() } }
}
pub union cb_st {
    pub read: unsafe extern "C" fn(),
    pub raw: u32,
}
impl Default for cb_st {
    fn default() -> Self { unsafe { core::mem::zeroed() } }
}
"#;
        let invalid = default_impls_with_invalid_zero_fields(indirect);
        assert!(
            invalid.contains(&"outer_st.inner: inner_st".to_string()),
            "{invalid:?}"
        );
        assert!(
            invalid.contains(&"outer_st.flags: [bool; 4]".to_string()),
            "{invalid:?}"
        );
        assert!(
            invalid.contains(&"outer_st.mode: my_bool".to_string()),
            "{invalid:?}"
        );
        assert!(
            invalid.iter().any(|s| s.starts_with("cb_st.read:")),
            "{invalid:?}"
        );

        // Unformatted (TokenStream fallback) one-line struct body.
        let unformatted = "pub struct flat_st { pub enabled : bool ; pub count : u32 ; } \
                           impl Default for flat_st { fn default() -> Self { loop {} } }";
        assert_eq!(
            default_impls_with_invalid_zero_fields(unformatted),
            ["flat_st.enabled: bool"]
        );

        // Zero-valid nesting through pointers/options stays valid.
        let valid = r#"
pub struct inner_ok {
    pub count: u32,
}
pub struct outer_ok {
    pub inner: inner_ok,
    pub callback: ::std::option::Option<unsafe extern "C" fn()>,
    pub table: [*mut core::ffi::c_void; 2],
}
impl Default for outer_ok {
    fn default() -> Self { unsafe { core::mem::zeroed() } }
}
"#;
        assert!(default_impls_with_invalid_zero_fields(valid).is_empty());
    }

    #[test]
    fn test_declares_private_seed() {
        for (bindings, expected) in [
            ("pub fn EVP_PKEY_get_private_seed();", true),
            ("pub fn EVP_PKEY_get_private_seed () ;", true),
            ("pub fn EVP_PKEY_get_private_seed_legacy();", false),
            ("pub fn prefix_EVP_PKEY_get_private_seed ();", false),
        ] {
            assert_eq!(declares_private_seed(bindings), expected, "{bindings}");
        }
    }

    #[test]
    fn test_strip_binding_link_prefixes() {
        for library_prefix in ["aws_lc_0_45_0", "aws_lc_fips_0_14_2"] {
            for platform_prefix in [r"\u{1}", r"\u{1}_", ""] {
                let bindings = format!(
                    "#[link_name = \"{platform_prefix}{library_prefix}_SHA256\"]\n\
                     pub fn SHA256();\n\
                     #[link_name = \"{platform_prefix}{library_prefix}_OPENSSL_ia32cap_P\"]\n\
                     pub static mut OPENSSL_ia32cap_P: [u32; 4];\n"
                );
                let expected = format!(
                    "#[link_name = \"{library_prefix}_SHA256\"]\n\
                     pub fn SHA256();\n\
                     #[link_name = \"{library_prefix}_OPENSSL_ia32cap_P\"]\n\
                     pub static mut OPENSSL_ia32cap_P: [u32; 4];\n"
                );
                let normalized = strip_binding_link_prefixes(&bindings);
                assert_eq!(normalized, expected);
                assert_eq!(strip_binding_link_prefixes(&normalized), normalized);
            }
        }
    }

    #[test]
    fn test_strip_binding_link_prefixes_unformatted() {
        for library_prefix in ["aws_lc_0_45_0", "aws_lc_fips_0_14_2"] {
            for platform_prefix in [r"\u{1}", r"\u{1}_", ""] {
                // TokenStream::to_string() is bindgen's fallback when rustfmt fails.
                let bindings = format!(
                    r#"extern "C" {{ # [link_name = "{platform_prefix}{library_prefix}_SHA256"] pub fn SHA256 () ; # [link_name = "{platform_prefix}{library_prefix}_OPENSSL_ia32cap_P"] pub static mut OPENSSL_ia32cap_P : [u32 ; 4] ; }}"#
                );
                let expected = format!(
                    r#"extern "C" {{ # [link_name = "{library_prefix}_SHA256"] pub fn SHA256 () ; # [link_name = "{library_prefix}_OPENSSL_ia32cap_P"] pub static mut OPENSSL_ia32cap_P : [u32 ; 4] ; }}"#
                );
                let normalized = strip_binding_link_prefixes(&bindings);
                assert_eq!(normalized, expected);
                assert_eq!(strip_binding_link_prefixes(&normalized), normalized);
            }
        }
    }

    #[test]
    fn test_strip_binding_link_prefixes_preserves_other_content() {
        let bindings = r#"pub const TEXT: &str = "\u{1}_aws_lc_";
#[link_name = "\u{1}unrelated_symbol"]
pub fn unrelated_symbol();
#[link_name = "_already_mangled_symbol"]
pub fn already_mangled_symbol();
# [link_name = "\u{1}_unrelated_symbol"] pub fn unformatted_unrelated_symbol () ;
extern "C" {
    pub fn SHA256();
}
"#;
        assert_eq!(strip_binding_link_prefixes(bindings), bindings);
        assert_eq!(strip_binding_link_prefixes(""), "");
    }
}
