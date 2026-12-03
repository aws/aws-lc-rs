// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#![allow(clippy::module_name_repetitions)]

use crate::aws_lc::{
    EVP_KDF_SSHKDF_TYPE_ENCRYPTION_KEY_CLI_TO_SRV, EVP_KDF_SSHKDF_TYPE_ENCRYPTION_KEY_SRV_TO_CLI,
    EVP_KDF_SSHKDF_TYPE_INITIAL_IV_CLI_TO_SRV, EVP_KDF_SSHKDF_TYPE_INITIAL_IV_SRV_TO_CLI,
    EVP_KDF_SSHKDF_TYPE_INTEGRITY_KEY_CLI_TO_SRV, EVP_KDF_SSHKDF_TYPE_INTEGRITY_KEY_SRV_TO_CLI,
    EVP_MD, SSHKDF,
};

use crate::digest::{match_digest_type, AlgorithmID};
use crate::error::Unspecified;
use crate::fips::indicator_check;
use crate::ptr::ConstPointer;
use core::ffi::c_char;

/// SSHKDF with SHA-1
const SSHKDF_SHA1_FOR_LEGACY_USE_ONLY: SshkdfAlgorithm = SshkdfAlgorithm {
    id: SshkdfAlgorithmId::Sha1ForLegacyUseOnly,
};

/// SSHKDF with SHA-224
const SSHKDF_SHA224: SshkdfAlgorithm = SshkdfAlgorithm {
    id: SshkdfAlgorithmId::Sha224,
};

/// SSHKDF with SHA-256
const SSHKDF_SHA256: SshkdfAlgorithm = SshkdfAlgorithm {
    id: SshkdfAlgorithmId::Sha256,
};

/// SSHKDF with SHA-384
const SSHKDF_SHA384: SshkdfAlgorithm = SshkdfAlgorithm {
    id: SshkdfAlgorithmId::Sha384,
};

/// SSHKDF with SHA-512
const SSHKDF_SHA512: SshkdfAlgorithm = SshkdfAlgorithm {
    id: SshkdfAlgorithmId::Sha512,
};

/// Retrieve [`SshkdfAlgorithm`] using the [`SshkdfAlgorithmId`] specified by `id`.
#[must_use]
pub const fn get_sshkdf_algorithm(id: SshkdfAlgorithmId) -> Option<&'static SshkdfAlgorithm> {
    Some(match id {
        SshkdfAlgorithmId::Sha1ForLegacyUseOnly => &SSHKDF_SHA1_FOR_LEGACY_USE_ONLY,
        SshkdfAlgorithmId::Sha224 => &SSHKDF_SHA224,
        SshkdfAlgorithmId::Sha256 => &SSHKDF_SHA256,
        SshkdfAlgorithmId::Sha384 => &SSHKDF_SHA384,
        SshkdfAlgorithmId::Sha512 => &SSHKDF_SHA512,
    })
}

/// SSH Key Derivation Function Algorithm
pub struct SshkdfAlgorithm {
    id: SshkdfAlgorithmId,
}

impl SshkdfAlgorithm {
    /// Returns the SSHKDF Algorithm Identifier
    #[must_use]
    pub fn id(&self) -> SshkdfAlgorithmId {
        self.id
    }

    #[must_use]
    fn get_evp_md(&self) -> ConstPointer<'_, EVP_MD> {
        match_digest_type(match self.id {
            SshkdfAlgorithmId::Sha1ForLegacyUseOnly => &AlgorithmID::SHA1,
            SshkdfAlgorithmId::Sha224 => &AlgorithmID::SHA224,
            SshkdfAlgorithmId::Sha256 => &AlgorithmID::SHA256,
            SshkdfAlgorithmId::Sha384 => &AlgorithmID::SHA384,
            SshkdfAlgorithmId::Sha512 => &AlgorithmID::SHA512,
        })
    }
}

impl PartialEq for SshkdfAlgorithm {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for SshkdfAlgorithm {}

impl core::fmt::Debug for SshkdfAlgorithm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&self.id, f)
    }
}

/// SSH Key Derivation Function Algorithm Identifier
///
/// The hash function is determined by the key exchange method that was
/// negotiated for the SSH connection.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SshkdfAlgorithmId {
    /// SSHKDF with SHA-1. Deprecated.
    ///
    /// SHA-1 is only used by legacy key exchange methods, such as
    /// `diffie-hellman-group14-sha1`. It should only be used to interoperate
    /// with peers that support nothing stronger.
    Sha1ForLegacyUseOnly,

    /// SSHKDF with SHA-224
    ///
    /// No key exchange method in the IANA registry uses SHA-224. It is only
    /// used by vendor-specific methods, such as
    /// `diffie-hellman-group14-sha224@ssh.com`.
    Sha224,

    /// SSHKDF with SHA-256
    Sha256,

    /// SSHKDF with SHA-384
    Sha384,

    /// SSHKDF with SHA-512
    Sha512,
}

/// Identifies which of the values defined in [RFC 4253 section 7.2] is derived.
///
/// Each value is derived with a different single character, shown in quotes
/// below, so that the values are independent of each other.
///
/// [RFC 4253 section 7.2]: https://www.rfc-editor.org/rfc/rfc4253#section-7.2
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SshkdfKeyType {
    /// Initial IV, client to server (`"A"`)
    InitialIvClientToServer,

    /// Initial IV, server to client (`"B"`)
    InitialIvServerToClient,

    /// Encryption key, client to server (`"C"`)
    EncryptionKeyClientToServer,

    /// Encryption key, server to client (`"D"`)
    EncryptionKeyServerToClient,

    /// Integrity key, client to server (`"E"`)
    IntegrityKeyClientToServer,

    /// Integrity key, server to client (`"F"`)
    IntegrityKeyServerToClient,
}

impl SshkdfKeyType {
    // Each constant is one of the ASCII characters 'A' through 'F', so it is
    // representable whether `c_char` is signed or unsigned.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    const fn as_c_char(self) -> c_char {
        (match self {
            Self::InitialIvClientToServer => EVP_KDF_SSHKDF_TYPE_INITIAL_IV_CLI_TO_SRV,
            Self::InitialIvServerToClient => EVP_KDF_SSHKDF_TYPE_INITIAL_IV_SRV_TO_CLI,
            Self::EncryptionKeyClientToServer => EVP_KDF_SSHKDF_TYPE_ENCRYPTION_KEY_CLI_TO_SRV,
            Self::EncryptionKeyServerToClient => EVP_KDF_SSHKDF_TYPE_ENCRYPTION_KEY_SRV_TO_CLI,
            Self::IntegrityKeyClientToServer => EVP_KDF_SSHKDF_TYPE_INTEGRITY_KEY_CLI_TO_SRV,
            Self::IntegrityKeyServerToClient => EVP_KDF_SSHKDF_TYPE_INTEGRITY_KEY_SRV_TO_CLI,
        }) as c_char
    }
}

/// # SSH Key Derivation Function (SSHKDF)
///
/// Derives one of the values that [RFC 4253 section 7.2] defines for the SSH
/// transport layer protocol: an initial IV, an encryption key or an integrity
/// key, for either direction. The number of bytes derived is `output.len()`.
/// The same derivation is specified in section 5.2 of [NIST SP 800-135r1].
///
/// This function should only be used by SSH implementations.
///
/// | Parameter       | RFC 4253 Section 7.2 Term
/// |-----------------|----------------------------------------------------------
/// | `algorithm`     | HASH (the hash of the key exchange method)
/// | `shared_secret` | K (shared secret), encoded as it was to compute H
/// | `exchange_hash` | H (exchange hash)
/// | `session_id`    | `session_id` (the exchange hash of the first key exchange)
/// | `key_type`      | The single character `"A"` through `"F"`
/// | `output`        | The derived IV or key
///
/// ## Input Validation and Defaults
/// * `shared_secret.len() > 0`, `exchange_hash.len() > 0` and `session_id.len() > 0`
/// * `output.len() > 0`
///
/// ## Implementation Notes
///
/// * `shared_secret` is hashed exactly as it is provided. It must therefore
///   already have the encoding with which the key exchange method hashed it
///   into `exchange_hash`, including the 4-byte length: an `mpint` for the
///   methods of RFC 4253, and a `string` for some others, such as hybrid
///   post-quantum methods.
/// * `exchange_hash` and `session_id` are equal for the first key exchange of
///   a connection and differ for every later one, because `session_id` never
///   changes. Providing them in the wrong order therefore goes unnoticed until
///   the first key re-exchange.
///
/// [RFC 4253 section 7.2]: https://www.rfc-editor.org/rfc/rfc4253#section-7.2
/// [NIST SP 800-135r1]: https://doi.org/10.6028/NIST.SP.800-135r1
///
/// # Errors
/// `Unspecified` is returned if input validation fails or an unexpected error occurs.
//
// # FIPS
// The following conditions must be met:
// * Algorithm is one of the following:
//   * `SshkdfAlgorithmId::Sha1ForLegacyUseOnly`
//   * `SshkdfAlgorithmId::Sha224`
//   * `SshkdfAlgorithmId::Sha256`
//   * `SshkdfAlgorithmId::Sha384`
//   * `SshkdfAlgorithmId::Sha512`
// * The function is used to derive keys for the SSH protocol. This KDF is only
//   approved for that purpose, which the service indicator is unable to verify.
pub fn sshkdf(
    algorithm: &'static SshkdfAlgorithm,
    shared_secret: &[u8],
    exchange_hash: &[u8],
    session_id: &[u8],
    key_type: SshkdfKeyType,
    output: &mut [u8],
) -> Result<(), Unspecified> {
    // AWS-LC rejects the other empty inputs, but accepts an empty output.
    if output.is_empty() {
        return Err(Unspecified);
    }

    let evp_md = algorithm.get_evp_md();
    let out_len = output.len();
    if 1 != indicator_check!(unsafe {
        SSHKDF(
            evp_md.as_const_ptr(),
            shared_secret.as_ptr(),
            shared_secret.len(),
            exchange_hash.as_ptr(),
            exchange_hash.len(),
            session_id.as_ptr(),
            session_id.len(),
            key_type.as_c_char(),
            output.as_mut_ptr(),
            out_len,
        )
    }) {
        crate::buffer::cleanse(output);
        return Err(Unspecified);
    }
    Ok(())
}
