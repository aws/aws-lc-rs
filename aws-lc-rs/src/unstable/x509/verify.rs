// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Certificate path verification against an explicitly configured trust snapshot.
//!
//! The caller supplies the target certificate, any untrusted issuer candidates,
//! the intended use, and the verification time. There is no system trust, issuer
//! fetching, revocation checking, or implicit use of the current time.
//!
//! Registering an anchor checks its native extension cache, Basic Constraints,
//! and supported name constraint forms, so a snapshot never contains an anchor
//! that fails them. Before path building, the verifier applies the same checks
//! to the target and to every issuer candidate, including candidates that may
//! not be selected. An irrelevant malformed or unsupported candidate can
//! therefore fail verification. AWS-LC then selects and validates one path.
//! Additional policy checks apply to the selected path, including the trust
//! anchor. Failure does not trigger a search for an alternative.
//!
//! Path verification is not session authentication and does not prove that a
//! peer possesses the leaf's private key. Callers must bind the result to the
//! intended peer and protocol session and verify the required proof of
//! possession. For protocols such as TR-34, callers also enforce certificate
//! roles and their required usages; see [`VerificationPurpose::PathOnly`].

use super::{Certificate, Error, ErrorKind, ErrorScope, MAX_CERT_DER};
use core::borrow::Borrow;
use core::hash::{Hash, Hasher};
use core::{fmt, ptr};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

mod checks;
mod error;
mod native;

pub use error::{VerificationError, VerificationErrorKind};

const MAX_ANCHORS: usize = 256;
const MAX_CANDIDATES: usize = 32;
const MAX_ANCHOR_BYTES: usize = 4 * 1024 * 1024;
const MAX_PRESENTED_BYTES: usize = 512 * 1024;
const DEFAULT_MAX_INTERMEDIATES: u8 = 8;
const MAX_INTERMEDIATES: u8 = 16;

// Also bounds the difference computed by AWS-LC's X509_cmp_time_posix.
const MIN_UNIX_TIME: i64 = -62_167_219_200; // 0000-01-01 00:00:00 UTC
const MAX_UNIX_TIME: i64 = 253_402_300_799; // 9999-12-31 23:59:59 UTC

/// An opaque identifier for one registration in a trust snapshot.
///
/// Cloning a snapshot preserves its identifiers. Registering the same DER in
/// a different builder yields a different identifier. An ID is neither a
/// certificate fingerprint nor a portable or persistent trust decision.
#[derive(Clone)]
pub struct AnchorId(Arc<()>);

impl PartialEq for AnchorId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for AnchorId {}

impl Hash for AnchorId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        ptr::hash(Arc::as_ptr(&self.0), state);
    }
}

impl fmt::Debug for AnchorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnchorId").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Anchor {
    id: AnchorId,
    cert: Certificate,
}

/// Collects the certificates to trust in a [`TrustStore`] snapshot.
///
/// A builder has no built-in trust anchors. No certificates are loaded from
/// the system, the environment, or the network.
#[derive(Debug, Default)]
pub struct TrustStoreBuilder {
    anchors: Vec<Anchor>,
    total_bytes: usize,
}

impl TrustStoreBuilder {
    /// Creates an empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a candidate trust anchor and returns its snapshot-local ID.
    ///
    /// Adding a certificate is an explicit trust decision, not a validity
    /// check. Registration rejects only a certificate that no verification
    /// could use: one whose extensions cannot be decoded, or whose name
    /// constraints or path length constraint are unsupported. The selected
    /// anchor must still meet the verification policy, including its CA
    /// constraints, validity, and key requirements. An anchor must be
    /// self-signed unless the caller explicitly enables
    /// [`VerificationPolicy::with_partial_chain`]. The target cannot be its
    /// own trust anchor.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::MalformedInput`] for an extension that cannot be
    /// decoded, [`ErrorKind::InvalidParameter`] for name constraints that
    /// verification does not support (see [`VerificationPolicy`]),
    /// [`ErrorKind::DuplicateAnchor`] if the same DER is already registered,
    /// or [`ErrorKind::LimitExceeded`] on exceeding 256 anchors, 64 KiB of DER
    /// per certificate, 4 MiB of anchor DER in total, or a `pathLenConstraint`
    /// above 255. A rejected certificate is not registered.
    pub fn add_anchor(&mut self, certificate: impl Borrow<Certificate>) -> Result<AnchorId, Error> {
        let cert = certificate.borrow();
        let der = cert.as_der();
        if der.len() > MAX_CERT_DER {
            return Err(ErrorKind::LimitExceeded.into());
        }

        if self
            .anchors
            .iter()
            .any(|anchor| anchor.cert.as_der() == der)
        {
            return Err(ErrorKind::DuplicateAnchor.into());
        }

        let total_bytes = self.total_bytes + der.len();
        if self.anchors.len() == MAX_ANCHORS || total_bytes > MAX_ANCHOR_BYTES {
            return Err(ErrorKind::LimitExceeded.into());
        }
        // Verification repeats these checks on every anchor in the snapshot,
        // selected or not. Report a failure to the caller registering the
        // certificate, not to every later verification.
        let _scope = ErrorScope::new();
        native::preflight(cert).map_err(|kind| match kind {
            VerificationErrorKind::InvalidCertificate => ErrorKind::MalformedInput,
            VerificationErrorKind::NameConstraintViolation => ErrorKind::InvalidParameter,
            VerificationErrorKind::LimitExceeded => ErrorKind::LimitExceeded,
            _ => ErrorKind::BackendFailure,
        })?;
        let id = AnchorId(Arc::new(()));
        self.anchors.push(Anchor {
            id: id.clone(),
            cert: cert.clone(),
        });
        self.total_bytes = total_bytes;
        Ok(id)
    }

    /// Consumes the builder and seals an immutable snapshot.
    ///
    /// An empty snapshot does not trust any path.
    #[must_use]
    pub fn build(self) -> TrustStore {
        TrustStore {
            anchors: self.anchors.into(),
        }
    }
}

/// An immutable, explicitly configured trust snapshot.
///
/// Clones share the snapshot and its anchor IDs. Each verification uses
/// separate native state. Build a new snapshot to rotate trust anchors.
///
/// Anchors can overlap (for example, renewed or cross-signed certificates with
/// the same subject and key). Which path is selected can depend on the
/// registered and presented certificates and their order. Verification returns
/// the exact configured anchor selected, not an interchangeable certificate
/// with the same subject or key, and does not promise to try every path.
#[derive(Clone, Debug)]
pub struct TrustStore {
    anchors: Arc<[Anchor]>,
}

impl TrustStore {
    /// Creates an empty [`TrustStoreBuilder`].
    #[must_use]
    pub fn builder() -> TrustStoreBuilder {
        TrustStoreBuilder::new()
    }

    /// Verifies an end-entity certificate at an explicit time using the
    /// untrusted issuer candidates.
    ///
    /// Only a certificate configured in this snapshot can terminate the path.
    /// A certificate supplied as an issuer candidate is not trusted just
    /// because it is self-signed or shares a subject or key with an anchor.
    /// Time comparisons use whole POSIX seconds, rounding toward the past.
    ///
    /// # Errors
    ///
    /// Returns a [`VerificationError`] if no acceptable path is selected. Up to
    /// 32 candidates can be supplied, with at most 64 KiB of DER per presented
    /// certificate and 512 KiB in total including `leaf`. The native search is
    /// bounded to one more intermediate than the policy allows. If AWS-LC
    /// validates a path over the policy limit, verification returns
    /// [`VerificationErrorKind::PathLengthExceeded`]. If the bounded search
    /// fails to find a trusted path, it can still return
    /// [`VerificationErrorKind::Untrusted`].
    /// A time outside UTC years 0000-9999 is rejected as
    /// [`VerificationErrorKind::InvalidParameter`].
    pub fn verify(
        &self,
        leaf: &Certificate,
        intermediates: &[Certificate],
        policy: &VerificationPolicy<'_>,
        time: SystemTime,
    ) -> Result<VerifiedPath, VerificationError> {
        let unix_time = posix_seconds(time)?;
        if intermediates.len() > MAX_CANDIDATES {
            return Err(VerificationError::new(VerificationErrorKind::LimitExceeded));
        }
        let mut total_bytes = 0;
        for cert in core::iter::once(leaf).chain(intermediates) {
            let len = cert.as_der().len();
            if len > MAX_CERT_DER {
                return Err(VerificationError::new(VerificationErrorKind::LimitExceeded));
            }
            total_bytes += len;
        }
        if total_bytes > MAX_PRESENTED_BYTES {
            return Err(VerificationError::new(VerificationErrorKind::LimitExceeded));
        }
        if self.anchors.is_empty() {
            return Err(VerificationError::new(VerificationErrorKind::Untrusted));
        }

        let _scope = ErrorScope::new();
        native::verify(&self.anchors, leaf, intermediates, policy, time, unix_time)
    }
}

fn posix_seconds(time: SystemTime) -> Result<i64, VerificationError> {
    // Use a wider type until after accounting for the sign and fractional part.
    let seconds = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::from(duration.as_secs()),
        Err(before_epoch) => {
            let duration = before_epoch.duration();
            // For example, a half second before 1970 is in POSIX second -1.
            -i128::from(duration.as_secs()) - i128::from(duration.subsec_nanos() != 0)
        }
    };
    i64::try_from(seconds)
        .ok()
        .filter(|seconds| (MIN_UNIX_TIME..=MAX_UNIX_TIME).contains(seconds))
        .ok_or_else(|| VerificationError::new(VerificationErrorKind::InvalidParameter))
}

/// The intended use of the target certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VerificationPurpose<'a> {
    /// TLS server with a DNS reference identity.
    ///
    /// The name must be an ASCII DNS hostname (convert internationalized
    /// names to A-labels first), without a trailing dot or wildcard. Matching
    /// is case-insensitive and exact against a `dNSName` subject alternative
    /// name. There is no wildcard matching or subject common-name fallback.
    TlsServerDns(&'a str),
    /// TLS server with an IP reference identity.
    ///
    /// The address must match an `iPAddress` subject alternative name exactly
    /// in its own address family. A textual DNS name does not match an IP.
    TlsServerIp(IpAddr),
    /// TLS client. No reference identity is checked by this verifier.
    TlsClient,
    /// Verify the path without TLS-specific identity or key usage checks.
    /// Mandatory path and algorithm checks still apply. A critical Extended
    /// Key Usage (EKU) extension anywhere on the path is rejected in this mode.
    /// Before using the path, the caller must check the noncritical EKU of
    /// every selected certificate, including the anchor, for the intended use.
    ///
    /// For example, a TR-34 key-distribution application can use this to
    /// validate a path for a signing or key-receiving certificate. The caller
    /// must independently bind the expected identity, enforce the certificate
    /// role and applicable usages, and authenticate the protocol messages.
    /// This mode alone does not establish possession of a key.
    PathOnly,
}

/// The caller's choice of certificate revocation checking policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Revocation {
    /// Do not check revocation. No CRLs or OCSP responses are used or fetched.
    NotChecked,
}

/// Verification purpose, revocation policy, and path length limit.
///
/// Verification checks the path's signatures, validity periods, CA and
/// purpose constraints, name constraints, and critical extensions. The time
/// must be at or after `notBefore` and strictly before `notAfter` of every
/// selected certificate, including the anchor. Any Key Usage extension on
/// the path must be well-formed and contain only defined bits, including in
/// path-only verification. Issuers must have CA basic constraints and, if key
/// usage is present, permit certificate signing. A leaf must not be a CA or
/// assert certificate signing. For TLS purposes, leaf key usage, if present,
/// must also permit digital signatures.
///
/// An input certificate's `pathLenConstraint` must be at most 255. Supported
/// name constraints are DNS subtrees (an optional leading dot limits the
/// subtree to subdomains) and IPv4/IPv6 networks with contiguous masks and
/// zero host bits. Other subtree types and explicit minimum or maximum
/// distances are rejected. Critical subject alternative names must contain
/// only valid literal DNS names or binary IP addresses. Unprocessed critical
/// extensions are rejected.
///
/// AWS-LC's certificate policy evaluation excludes the selected trust anchor.
/// Its critical certificate-policy extensions are rejected, and noncritical
/// certificate-policy extensions on the anchor must not be relied on to
/// restrict trust. Anchor validity and applicable CA and name constraints
/// are still checked.
///
/// The mandatory algorithm policy allows 2048-8192 bit RSA public keys with
/// odd exponents of at least 65537 and at most 33 bits, and named P-256,
/// P-384, or P-521 EC public keys. The original SPKI must use `rsaEncryption`
/// with DER `NULL` (or absent parameters for compatibility), or `id-ecPublicKey`
/// with the corresponding named-curve OID as its parameters. The signature on
/// every certificate below the trust anchor must use RSA PKCS#1 v1.5 or ECDSA
/// with SHA-256, SHA-384, or SHA-512. The inner and outer signature algorithm
/// identifiers must agree. RSA PKCS#1 v1.5 signature parameters may be `NULL`
/// or absent; ECDSA signature parameters must be absent. RSA-PSS certificate
/// signatures are not supported (independent of CSR signature support).
///
/// The trust anchor's public key is subject to this policy, but the algorithm
/// of its own signature is not: trust in an anchor comes from its
/// configuration, and no other certificate relies on that signature. Unless
/// partial-chain verification is enabled, AWS-LC must still be able to verify
/// the anchor's self-signature.
#[derive(Clone, Copy, Debug)]
pub struct VerificationPolicy<'a> {
    purpose: VerificationPurpose<'a>,
    revocation: Revocation,
    max_intermediates: u8,
    partial_chain: bool,
}

impl<'a> VerificationPolicy<'a> {
    /// Creates a policy with an explicit purpose and revocation policy.
    ///
    /// By default, it permits up to eight intermediates and requires a
    /// self-signed trust anchor with a verified self-signature.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidParameter`] on a malformed DNS reference name.
    pub fn new(purpose: VerificationPurpose<'a>, revocation: Revocation) -> Result<Self, Error> {
        if matches!(purpose, VerificationPurpose::TlsServerDns(name) if !valid_dns_name(name)) {
            return Err(ErrorKind::InvalidParameter.into());
        }
        Ok(Self {
            purpose,
            revocation,
            max_intermediates: DEFAULT_MAX_INTERMEDIATES,
            partial_chain: false,
        })
    }

    /// Allows a configured CA that is not self-signed to terminate the path.
    /// The anchor's own signature is not verified in this mode. Its validity,
    /// constraints, and key must still meet the policy. This does not trust
    /// unconfigured issuers.
    #[must_use]
    pub fn with_partial_chain(mut self) -> Self {
        self.partial_chain = true;
        self
    }

    /// Sets the maximum number of intermediates in the selected path, not
    /// counting the target or trust anchor. Set to zero for direct issuance.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::LimitExceeded`] for a value above 16.
    pub fn with_max_intermediates(mut self, max_intermediates: u8) -> Result<Self, Error> {
        if max_intermediates > MAX_INTERMEDIATES {
            return Err(ErrorKind::LimitExceeded.into());
        }
        self.max_intermediates = max_intermediates;
        Ok(self)
    }
}

fn valid_dns_name(name: &str) -> bool {
    if !(1..=253).contains(&name.len()) {
        return false;
    }
    // An all-numeric final label can be confused with an IPv4 address.
    let last = name.rsplit_once('.').map_or(name, |(_, label)| label);
    !last.bytes().all(|byte| byte.is_ascii_digit())
        && name.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}

/// An owned leaf-to-anchor path accepted by [`TrustStore::verify`].
///
/// The result applies to the supplied time, policy, and trust snapshot. It
/// is not a session credential, proof of private-key possession, or evidence
/// of the certificate holder's role in an application protocol.
#[derive(Clone, Debug)]
pub struct VerifiedPath {
    anchor_id: AnchorId,
    chain: Box<[Certificate]>,
    verification_time: SystemTime,
}

impl VerifiedPath {
    /// Returns the exact configured trust anchor's ID.
    #[must_use]
    pub fn anchor_id(&self) -> AnchorId {
        self.anchor_id.clone()
    }

    /// Returns the exact verification time supplied by the caller, including
    /// any fractional second.
    #[must_use]
    pub fn verification_time(&self) -> SystemTime {
        self.verification_time
    }

    /// Returns the leaf certificate passed to the verification call.
    #[must_use]
    pub fn leaf(&self) -> &Certificate {
        &self.chain[0]
    }

    /// Returns the exact configured trust anchor certificate.
    #[must_use]
    pub fn anchor(&self) -> &Certificate {
        &self.chain[self.chain.len() - 1]
    }

    /// Returns the selected certificates, starting with the leaf and ending
    /// with the configured anchor. This never includes unused candidates.
    #[must_use]
    pub fn chain(&self) -> &[Certificate] {
        &self.chain
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn dns_reference_names_are_literal_hostnames() {
        for name in ["localhost", "WwW.Example.COM", "xn--bcher-kva.example"] {
            assert!(VerificationPolicy::new(
                VerificationPurpose::TlsServerDns(name),
                Revocation::NotChecked,
            )
            .is_ok());
        }
        for name in [
            "",
            "*.example.com",
            ".example.com",
            "example.com.",
            "a..example.com",
            "a_.example.com",
            "-a.example.com",
            "a-.example.com",
            "a.example.123",
            "a\0.example.com",
            "127.0.0.1",
            "::1",
            "b\u{fc}cher.example",
        ] {
            assert!(VerificationPolicy::new(
                VerificationPurpose::TlsServerDns(name),
                Revocation::NotChecked,
            )
            .is_err());
        }
        let label = "a".repeat(64);
        assert!(!valid_dns_name(&label));
        let label = "a".repeat(63);
        assert!(valid_dns_name(&format!(
            "{label}.{label}.{label}.{}",
            "a".repeat(61)
        )));
        assert!(!valid_dns_name(&format!(
            "{label}.{label}.{label}.{}",
            "a".repeat(62)
        )));
    }

    #[test]
    fn posix_seconds_floor_fractional_times() {
        assert_eq!(posix_seconds(UNIX_EPOCH), Ok(0));
        assert_eq!(
            posix_seconds(UNIX_EPOCH + Duration::from_millis(999)),
            Ok(0)
        );
        assert_eq!(posix_seconds(UNIX_EPOCH - Duration::from_millis(1)), Ok(-1));
        assert_eq!(posix_seconds(UNIX_EPOCH - Duration::from_secs(1)), Ok(-1));
        assert_eq!(
            posix_seconds(UNIX_EPOCH - Duration::from_millis(1001)),
            Ok(-2)
        );
    }

    #[test]
    fn posix_seconds_are_bounded_to_x509_time_range() {
        let min = UNIX_EPOCH.checked_sub(Duration::from_secs(MIN_UNIX_TIME.unsigned_abs()));
        let max =
            UNIX_EPOCH.checked_add(Duration::from_secs(u64::try_from(MAX_UNIX_TIME).unwrap()));
        if let Some(min) = min {
            assert_eq!(posix_seconds(min), Ok(MIN_UNIX_TIME));
            if let Some(before) = min.checked_sub(Duration::from_millis(1)) {
                assert_eq!(
                    posix_seconds(before).unwrap_err().kind(),
                    VerificationErrorKind::InvalidParameter
                );
            }
        }
        if let Some(max) = max {
            assert_eq!(posix_seconds(max), Ok(MAX_UNIX_TIME));
            if let Some(after) = max.checked_add(Duration::from_secs(1)) {
                assert_eq!(
                    posix_seconds(after).unwrap_err().kind(),
                    VerificationErrorKind::InvalidParameter
                );
            }
        }
    }

    #[test]
    fn partial_chain_is_opt_in_and_depth_is_bounded() {
        let policy =
            VerificationPolicy::new(VerificationPurpose::PathOnly, Revocation::NotChecked).unwrap();
        assert!(!policy.partial_chain);
        assert!(policy.with_partial_chain().partial_chain);
        assert!(policy.with_max_intermediates(0).is_ok());
        assert!(policy.with_max_intermediates(MAX_INTERMEDIATES).is_ok());
        assert!(policy
            .with_max_intermediates(MAX_INTERMEDIATES + 1)
            .is_err());
    }

    #[test]
    fn anchor_id_uses_allocation_identity() {
        let id = AnchorId(Arc::new(()));
        let duplicate = id.clone();
        let other = AnchorId(Arc::new(()));
        assert_eq!(id, duplicate);
        assert_ne!(id, other);
        assert_eq!(
            std::collections::HashSet::from([id, duplicate, other]).len(),
            2
        );
    }

    #[test]
    fn trust_snapshot_and_result_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<TrustStore>();
        assert_send_sync::<VerifiedPath>();
    }
}
