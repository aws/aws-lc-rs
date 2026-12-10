// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use super::{
    checks, Anchor, Certificate, ErrorKind, Revocation, VerificationError,
    VerificationErrorKind as Failure, VerificationPolicy, VerificationPurpose, VerifiedPath,
};
use crate::aws_lc as lc;
use crate::ptr::LcPtr;
use crate::unstable::x509::certificate::KeyUsage;
use core::ffi::c_int;
use core::ptr;
use std::net::IpAddr;
use std::os::raw::{c_long, c_uint, c_ulong};
use std::time::SystemTime;

// Only the container is freed by OPENSSL_sk_free. Each X509 has its own owner.
struct NativeCertificates<'a> {
    stack: LcPtr<lc::OPENSSL_STACK>,
    entries: Vec<(LcPtr<lc::X509>, &'a Certificate)>,
}

impl<'a> NativeCertificates<'a> {
    fn new(
        certs: impl ExactSizeIterator<Item = &'a Certificate>,
    ) -> Result<Self, VerificationError> {
        // SAFETY: The returned stack (if non-null) is a new owned allocation.
        let mut stack = LcPtr::new(unsafe { lc::OPENSSL_sk_new_null() })
            .map_err(|()| VerificationError::new(Failure::BackendFailure))?;
        let mut entries = Vec::with_capacity(certs.len());
        for cert in certs {
            let mut x509 = parse_and_preflight(cert).map_err(VerificationError::new)?;
            // SAFETY: The stack is live and does not take ownership of X509s.
            if unsafe { lc::OPENSSL_sk_push(stack.as_mut_ptr(), x509.as_mut_ptr().cast()) } == 0 {
                return Err(VerificationError::new(Failure::BackendFailure));
            }
            entries.push((x509, cert));
        }
        Ok(Self { stack, entries })
    }

    fn as_mut_ptr(&mut self) -> *mut lc::stack_st_X509 {
        // STACK_OF(X509) is the typed wrapper around OPENSSL_STACK.
        self.stack.as_mut_ptr().cast()
    }
}

#[allow(clippy::cast_sign_loss)] // AWS-LC declares these positive flag constants as signed.
fn parse_and_preflight(cert: &Certificate) -> Result<LcPtr<lc::X509>, Failure> {
    let constraints = cert
        .basic_constraints()
        .map_err(|error| match error.kind() {
            ErrorKind::LimitExceeded => Failure::LimitExceeded,
            ErrorKind::BackendFailure => Failure::BackendFailure,
            _ => Failure::InvalidCertificate,
        })?;
    checks::check_name_constraints(cert)?;

    // Certificate has already checked its immutable encoding on construction.
    let mut native = cert.parse_native().map_err(|_| Failure::BackendFailure)?;
    // SAFETY: native owns a live X509, and the flags query initializes its
    // extension cache. Validate it before the verifier can read the cache.
    let flags = unsafe { lc::X509_get_extension_flags(native.as_mut_ptr()) };
    if flags & lc::EXFLAG_INVALID as u32 != 0
        || (flags & lc::EXFLAG_BCONS as u32 != 0) != constraints.is_some()
        || (flags & lc::EXFLAG_CA as u32 != 0) != constraints.is_some_and(|value| value.ca)
    {
        return Err(Failure::InvalidCertificate);
    }
    // SAFETY: native is still live. The typed limit and comparison prevent
    // either the c_long maximum or a misleading absent value from passing.
    let path_len = unsafe { lc::X509_get_pathlen(native.as_mut_ptr()) };
    checks::check_cached_path_len(constraints, path_len)?;
    Ok(native)
}

// Registration applies the checks that verification repeats on every anchor
// before path building, so a snapshot never holds an anchor that fails them.
pub(super) fn preflight(cert: &Certificate) -> Result<(), Failure> {
    parse_and_preflight(cert).map(|_| ())
}

pub(super) fn verify(
    anchors: &[Anchor],
    leaf: &Certificate,
    intermediates: &[Certificate],
    policy: &VerificationPolicy<'_>,
    time: SystemTime,
    unix_time: i64,
) -> Result<VerifiedPath, VerificationError> {
    crate::init();
    let mut native_leaf =
        parse_and_preflight(leaf).map_err(|kind| VerificationError::at_depth(kind, 0))?;
    let mut untrusted = NativeCertificates::new(intermediates.iter())?;
    let mut trusted = NativeCertificates::new(anchors.iter().map(|anchor| &anchor.cert))?;

    // Use the exact configured objects in a trusted stack. The store is empty
    // and has no lookups configured, including in backend paths that consult
    // the store rather than the trusted stack.
    // SAFETY: Each constructor returns a new owned allocation or null.
    let mut store = LcPtr::new(unsafe { lc::X509_STORE_new() })
        .map_err(|()| VerificationError::new(Failure::BackendFailure))?;
    let mut ctx = LcPtr::new(unsafe { lc::X509_STORE_CTX_new() })
        .map_err(|()| VerificationError::new(Failure::BackendFailure))?;
    let ctx_ptr = ctx.as_mut_ptr();
    // SAFETY: The store, leaf and both stacks (and their entries) remain live
    // until after the context is dropped. The context does not consume them.
    let param = unsafe {
        if lc::X509_STORE_CTX_init(
            ctx_ptr,
            store.as_mut_ptr(),
            native_leaf.as_mut_ptr(),
            untrusted.as_mut_ptr(),
        ) != 1
        {
            return Err(VerificationError::new(Failure::BackendFailure));
        }
        lc::X509_STORE_CTX_set0_trusted_stack(ctx_ptr, trusted.as_mut_ptr());
        lc::X509_STORE_CTX_get0_param(ctx_ptr)
    };
    if param.is_null() {
        return Err(VerificationError::new(Failure::BackendFailure));
    }
    // SAFETY: param is the live, private verification parameter object of ctx.
    unsafe { configure(param, policy, unix_time)? };

    // SAFETY: The context and all inputs are live and configured for a single
    // verification. No callback is installed to override verification failures.
    let (result, code) = unsafe {
        let result = lc::X509_verify_cert(ctx_ptr);
        (result, lc::X509_STORE_CTX_get_error(ctx_ptr))
    };
    if result != 1 || code != lc::X509_V_OK {
        return Err(VerificationError::from_native_error(
            code,
            failed_certificate_depth(&mut ctx),
        ));
    }

    // SAFETY: ctx holds the chain and its certificate references until drop.
    let chain = unsafe { lc::X509_STORE_CTX_get0_chain(ctx_ptr) }.cast::<lc::OPENSSL_STACK>();
    if chain.is_null() {
        return Err(VerificationError::new(Failure::BackendFailure));
    }
    // SAFETY: chain is a live STACK_OF(X509) borrowed from ctx.
    let chain_len = unsafe { lc::OPENSSL_sk_num(chain) };
    if chain_len < 2 {
        return Err(VerificationError::new(Failure::Untrusted));
    }
    if chain_len > usize::from(policy.max_intermediates) + 2 {
        return Err(VerificationError::new(Failure::PathLengthExceeded));
    }
    let last = chain_len - 1;
    // SAFETY: last is a valid index of the live stack. The result is only
    // used to identify the exact object, never dereferenced directly.
    let selected = unsafe { lc::OPENSSL_sk_value(chain, last) }.cast::<lc::X509>();
    let anchor_index = selected_anchor_index(&trusted, selected, last, policy.partial_chain)?;

    let mut certificates = Vec::with_capacity(chain_len);
    let mut ca_count_below = 0;
    for depth in 0..chain_len {
        // SAFETY: depth is in bounds of the live stack; only compare pointers.
        let selected = unsafe { lc::OPENSSL_sk_value(chain, depth) }.cast::<lc::X509>();
        let (native, original) = if depth == 0 {
            if !ptr::eq(native_leaf.as_const_ptr(), selected) {
                return Err(VerificationError::at_depth(Failure::Untrusted, 0));
            }
            (&mut native_leaf, leaf)
        } else if depth == last {
            let (native, original) = &mut trusted.entries[anchor_index];
            (native, *original)
        } else {
            // A configured non-self-signed CA may participate as an ordinary
            // intermediate when partial-chain termination is disabled.
            let (native, original) = untrusted
                .entries
                .iter_mut()
                .chain(&mut trusted.entries)
                .find(|(native, _)| ptr::eq(native.as_const_ptr(), selected))
                .ok_or_else(|| VerificationError::at_depth(Failure::BackendFailure, depth))?;
            (native, *original)
        };
        let role = match depth {
            0 => PathRole::Leaf,
            _ if depth == last => PathRole::Anchor,
            _ => PathRole::Intermediate,
        };
        check_certificate(native, original, role, policy.purpose, &mut ca_count_below)
            .map_err(|kind| VerificationError::at_depth(kind, depth))?;
        certificates.push(original.clone());
    }

    Ok(VerifiedPath {
        anchor_id: anchors[anchor_index].id.clone(),
        chain: certificates.into_boxed_slice(),
        verification_time: time,
    })
}

fn selected_anchor_index(
    trusted: &NativeCertificates<'_>,
    selected: *mut lc::X509,
    depth: usize,
    partial_chain: bool,
) -> Result<usize, VerificationError> {
    let index = trusted
        .entries
        .iter()
        .position(|(native, _)| ptr::eq(native.as_const_ptr(), selected))
        .ok_or_else(|| VerificationError::at_depth(Failure::Untrusted, depth))?;
    // CHECK_SS_SIGNATURE only verifies the terminal signature when AWS-LC's
    // issuer check considers the certificate its own issuer. Require that
    // predicate as well, so default verification cannot skip the self-signature.
    // SAFETY: selected matched a live, owned certificate in the trusted stack.
    if !partial_chain && unsafe { lc::X509_check_issued(selected, selected) } != lc::X509_V_OK {
        return Err(VerificationError::at_depth(Failure::Untrusted, depth));
    }
    Ok(index)
}

fn failed_certificate_depth(ctx: &mut LcPtr<lc::X509_STORE_CTX>) -> Option<usize> {
    // SAFETY: All getters borrow from the live ctx; we only compare pointers.
    unsafe {
        let ctx = ctx.as_mut_ptr();
        let cert = lc::X509_STORE_CTX_get_current_cert(ctx);
        let chain = lc::X509_STORE_CTX_get0_chain(ctx).cast::<lc::OPENSSL_STACK>();
        if cert.is_null() || chain.is_null() {
            return None;
        }
        // Some backend checks set current_cert but do not update error_depth.
        (0..lc::OPENSSL_sk_num(chain))
            .find(|&index| ptr::eq(lc::OPENSSL_sk_value(chain, index).cast::<lc::X509>(), cert))
    }
}

#[allow(clippy::cast_sign_loss)] // AWS-LC declares these positive flag constants as signed.
unsafe fn configure(
    param: *mut lc::X509_VERIFY_PARAM,
    policy: &VerificationPolicy<'_>,
    unix_time: i64,
) -> Result<(), VerificationError> {
    let (purpose, trust) = match policy.purpose {
        VerificationPurpose::TlsServerDns(_) | VerificationPurpose::TlsServerIp(_) => {
            (lc::X509_PURPOSE_SSL_SERVER, lc::X509_TRUST_SSL_SERVER)
        }
        VerificationPurpose::TlsClient => (lc::X509_PURPOSE_SSL_CLIENT, lc::X509_TRUST_SSL_CLIENT),
        VerificationPurpose::PathOnly => (lc::X509_PURPOSE_ANY, lc::X509_TRUST_COMPAT),
    };
    let anchor_flags = if policy.partial_chain {
        lc::X509_V_FLAG_PARTIAL_CHAIN
    } else {
        lc::X509_V_FLAG_CHECK_SS_SIGNATURE
    };
    let revocation_flags = match policy.revocation {
        Revocation::NotChecked => 0,
    };
    let flags = (lc::X509_V_FLAG_TRUSTED_FIRST
        | lc::X509_V_FLAG_NO_ALT_CHAINS
        | lc::X509_V_FLAG_POLICY_CHECK
        | anchor_flags
        | revocation_flags) as c_ulong;
    // SAFETY: param is exclusively used by this verification. Clear inherited
    // flags before setting any so no inherited flag can disable a check.
    let success = unsafe {
        lc::X509_VERIFY_PARAM_clear_flags(param, lc::X509_VERIFY_PARAM_get_flags(param)) == 1
            && lc::X509_VERIFY_PARAM_set_flags(param, flags) == 1
            && lc::X509_VERIFY_PARAM_set_purpose(param, purpose) == 1
            && lc::X509_VERIFY_PARAM_set_trust(param, trust) == 1
    };
    if !success {
        return Err(VerificationError::new(Failure::BackendFailure));
    }
    let host_flags =
        (lc::X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | lc::X509_CHECK_FLAG_NO_WILDCARDS) as c_uint;
    // SAFETY: param remains live; both set1 APIs copy the provided bytes.
    let identity_configured = unsafe {
        lc::X509_VERIFY_PARAM_set_time_posix(param, unix_time);
        // Let the builder finish a path one intermediate over the limit so
        // we can report excess depth without guessing from a truncated path.
        lc::X509_VERIFY_PARAM_set_depth(param, i32::from(policy.max_intermediates) + 1);
        // Also disable the CN fallback in name constraint processing.
        lc::X509_VERIFY_PARAM_set_hostflags(param, host_flags);
        match policy.purpose {
            VerificationPurpose::TlsServerDns(name) => {
                lc::X509_VERIFY_PARAM_set1_host(param, name.as_ptr().cast(), name.len())
            }
            VerificationPurpose::TlsServerIp(ip) => match ip {
                IpAddr::V4(ip) => set_ip(param, &ip.octets()),
                IpAddr::V6(ip) => set_ip(param, &ip.octets()),
            },
            VerificationPurpose::TlsClient | VerificationPurpose::PathOnly => 1,
        }
    };
    if identity_configured != 1 {
        return Err(VerificationError::new(Failure::BackendFailure));
    }
    Ok(())
}

unsafe fn set_ip(param: *mut lc::X509_VERIFY_PARAM, ip: &[u8]) -> c_int {
    // SAFETY: param is live and set1_ip copies the length-delimited address.
    unsafe { lc::X509_VERIFY_PARAM_set1_ip(param, ip.as_ptr(), ip.len()) }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathRole {
    Leaf,
    Intermediate,
    Anchor,
}

#[allow(clippy::cast_sign_loss)] // AWS-LC declares these positive flag constants as signed.
fn check_certificate(
    cert: &mut LcPtr<lc::X509>,
    original: &Certificate,
    role: PathRole,
    purpose: VerificationPurpose<'_>,
    ca_count_below: &mut c_long,
) -> Result<(), Failure> {
    // SAFETY: cert owns a live X509 for the duration of all queries below.
    let flags = unsafe { lc::X509_get_extension_flags(cert.as_mut_ptr()) };
    if flags & lc::EXFLAG_INVALID as u32 != 0 {
        return Err(Failure::InvalidCertificate);
    }
    let is_ca = flags & lc::EXFLAG_CA as u32 != 0;
    // Check the original named bit list even in PathOnly mode. The native
    // cache exposes only a bitmask and can lose unrecognized bits.
    let usage = original
        .key_usage()
        .map_err(|_| Failure::InvalidCertificate)?;
    if role == PathRole::Leaf {
        if is_ca || usage.is_some_and(|ku| ku.contains(KeyUsage::KEY_CERT_SIGN)) {
            return Err(Failure::InvalidCa);
        }
        if purpose != VerificationPurpose::PathOnly
            && usage.is_some_and(|ku| !ku.contains(KeyUsage::DIGITAL_SIGNATURE))
        {
            return Err(Failure::InvalidPurpose);
        }
    } else {
        // AWS-LC also allows certain legacy v1 anchors without basic
        // constraints. This API requires cA, including on the anchor.
        if !is_ca || usage.is_some_and(|ku| !ku.contains(KeyUsage::KEY_CERT_SIGN)) {
            return Err(Failure::InvalidCa);
        }
        // The native path length check skips self-issued issuers such as
        // many roots. Apply their constraint too, counting only non-self-
        // issued intermediates below this certificate, never the target. The
        // preflight compared this value to the typed DER constraint.
        let path_len = unsafe { lc::X509_get_pathlen(cert.as_mut_ptr()) };
        if path_len >= 0 && *ca_count_below > path_len {
            return Err(Failure::PathLengthExceeded);
        }
        if flags & lc::EXFLAG_SI as u32 == 0 {
            *ca_count_below += 1;
        }
    }
    check_extensions(cert, original, role, purpose)?;
    check_key(cert, original)?;
    // Trust in the anchor comes from its configuration. No certificate on the
    // path relies on the anchor's own signature, so only its key is restricted.
    if role == PathRole::Anchor {
        return Ok(());
    }
    check_signature_algorithm(cert)
}

fn check_extensions(
    cert: &LcPtr<lc::X509>,
    original: &Certificate,
    role: PathRole,
    purpose: VerificationPurpose<'_>,
) -> Result<(), Failure> {
    let x509 = cert.as_const_ptr();
    // SAFETY: x509 is live and the extension indexes are only used for this
    // cert. Extension and OID pointers are borrowed and never escape.
    unsafe {
        let count = lc::X509_get_ext_count(x509);
        let mut oids =
            Vec::with_capacity(usize::try_from(count).map_err(|_| Failure::BackendFailure)?);
        for pos in 0..count {
            let extension = lc::X509_get_ext(x509, pos);
            if extension.is_null() {
                return Err(Failure::BackendFailure);
            }
            let oid = lc::X509_EXTENSION_get_object(extension);
            if oid.is_null() {
                return Err(Failure::InvalidCertificate);
            }
            oids.push(oid);
            let nid = lc::OBJ_obj2nid(oid);
            if role == PathRole::Leaf
                && matches!(nid, lc::NID_name_constraints | lc::NID_policy_mappings)
            {
                return Err(Failure::InvalidCertificate);
            }
            if lc::X509_EXTENSION_get_critical(extension) == 0 {
                continue;
            }
            let processed = match nid {
                lc::NID_basic_constraints | lc::NID_key_usage | lc::NID_name_constraints => true,
                lc::NID_ext_key_usage => {
                    checks::critical_eku(purpose, original.extended_key_usage())?;
                    true
                }
                lc::NID_subject_alt_name => {
                    checks::critical_san(original.subject_alt_names())?;
                    true
                }
                // The native purpose check consults this only on a TLS leaf.
                lc::NID_netscape_cert_type => {
                    role == PathRole::Leaf && purpose != VerificationPurpose::PathOnly
                }
                // The native policy evaluator excludes the trust anchor.
                lc::NID_policy_constraints
                | lc::NID_policy_mappings
                | lc::NID_inhibit_any_policy => role != PathRole::Anchor,
                // This includes certificate policies (the backend does not
                // evaluate qualifiers) and CRL distribution points (this API
                // does not process revocation).
                _ => false,
            };
            if !processed {
                return Err(Failure::CriticalExtension);
            }
        }
        // The native verifier's extension cache detects duplicates only for
        // certain extensions. Compare complete OIDs, including unknown ones.
        oids.sort_unstable_by(|a, b| lc::OBJ_cmp(*a, *b).cmp(&0));
        if oids
            .windows(2)
            .any(|pair| lc::OBJ_cmp(pair[0], pair[1]) == 0)
        {
            return Err(Failure::InvalidCertificate);
        }
    }
    Ok(())
}

fn check_key(cert: &LcPtr<lc::X509>, original: &Certificate) -> Result<(), Failure> {
    let algorithm = checks::public_key_algorithm(original)?;
    // SAFETY: The EVP_PKEY, concrete key, exponent and group pointers, when
    // non-null, are borrowed from cert and used only while it is live.
    let supported = unsafe {
        let key = lc::X509_get0_pubkey(cert.as_const_ptr());
        if key.is_null() {
            return Err(Failure::UnsupportedAlgorithm);
        }
        match (algorithm, lc::EVP_PKEY_id(key)) {
            (checks::PublicKeyAlgorithm::Rsa, lc::EVP_PKEY_RSA) => {
                let rsa = lc::EVP_PKEY_get0_RSA(key);
                if rsa.is_null() {
                    return Err(Failure::UnsupportedAlgorithm);
                }
                let e = lc::RSA_get0_e(rsa);
                (2048..=8192).contains(&lc::EVP_PKEY_bits(key))
                    && !e.is_null()
                    && lc::BN_is_negative(e) == 0
                    && lc::BN_is_odd(e) == 1
                    && (17..=33).contains(&lc::BN_num_bits(e))
            }
            (checks::PublicKeyAlgorithm::Ec(curve), lc::EVP_PKEY_EC) => {
                let ec = lc::EVP_PKEY_get0_EC_KEY(key);
                if ec.is_null() {
                    return Err(Failure::UnsupportedAlgorithm);
                }
                let group = lc::EC_KEY_get0_group(ec);
                !group.is_null()
                    && lc::EC_KEY_decoded_from_explicit_params(ec) == 0
                    && lc::EC_GROUP_get_curve_name(group) == curve
                    && lc::EC_KEY_check_key(ec) == 1
            }
            _ => false,
        }
    };
    if !supported {
        return Err(Failure::UnsupportedAlgorithm);
    }
    Ok(())
}

fn check_signature_algorithm(cert: &LcPtr<lc::X509>) -> Result<(), Failure> {
    let x509 = cert.as_const_ptr();
    // SAFETY: Both algorithm identifiers are borrowed only while cert is alive.
    let supported = unsafe {
        let mut outer = ptr::null();
        lc::X509_get0_signature(ptr::null_mut(), ptr::addr_of_mut!(outer), x509);
        let inner = lc::X509_get0_tbs_sigalg(x509);
        if outer.is_null() || inner.is_null() || lc::X509_ALGOR_cmp(outer, inner) != 0 {
            return Err(Failure::InvalidSignature);
        }
        let mut param_type = lc::V_ASN1_UNDEF;
        lc::X509_ALGOR_get0(
            ptr::null_mut(),
            ptr::addr_of_mut!(param_type),
            ptr::null_mut(),
            outer,
        );
        match lc::X509_get_signature_nid(x509) {
            lc::NID_sha256WithRSAEncryption
            | lc::NID_sha384WithRSAEncryption
            | lc::NID_sha512WithRSAEncryption => {
                matches!(param_type, lc::V_ASN1_NULL | lc::V_ASN1_UNDEF)
            }
            lc::NID_ecdsa_with_SHA256 | lc::NID_ecdsa_with_SHA384 | lc::NID_ecdsa_with_SHA512 => {
                param_type == lc::V_ASN1_UNDEF
            }
            _ => false,
        }
    };
    if !supported {
        return Err(Failure::UnsupportedAlgorithm);
    }
    Ok(())
}
