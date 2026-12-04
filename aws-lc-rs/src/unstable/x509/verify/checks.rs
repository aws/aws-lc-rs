// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use super::{valid_dns_name, VerificationErrorKind as Failure, VerificationPurpose};
use crate::aws_lc as lc;
use crate::cbs::build_CBS;
use crate::unstable::x509::certificate::{BasicConstraints, GeneralName, ObjectIdentifier};
use crate::unstable::x509::{Certificate, Error};
use core::ffi::{c_int, c_long};
use core::ptr;

const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const ID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
// Complete DER parameters, including the OID tag and length.
const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const P521: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
const DER_NULL: &[u8] = &[0x05, 0x00];

#[derive(Debug, Eq, PartialEq)]
pub(super) enum PublicKeyAlgorithm {
    Rsa,
    Ec(c_int),
}

pub(super) fn public_key_algorithm(cert: &Certificate) -> Result<PublicKeyAlgorithm, Failure> {
    let spki = cert
        .subject_public_key_info()
        .map_err(|_| Failure::InvalidCertificate)?;
    if spki.subject_public_key().unused_bits() != 0 {
        return Err(Failure::InvalidCertificate);
    }
    let alg = spki.algorithm();
    spki_algorithm(alg.oid.as_der_value(), alg.parameters_der)
}

fn spki_algorithm(oid: &[u8], parameters: Option<&[u8]>) -> Result<PublicKeyAlgorithm, Failure> {
    match (oid, parameters) {
        (RSA_ENCRYPTION, None | Some(DER_NULL)) => Ok(PublicKeyAlgorithm::Rsa),
        (ID_EC_PUBLIC_KEY, Some(P256)) => Ok(PublicKeyAlgorithm::Ec(lc::NID_X9_62_prime256v1)),
        (ID_EC_PUBLIC_KEY, Some(P384)) => Ok(PublicKeyAlgorithm::Ec(lc::NID_secp384r1)),
        (ID_EC_PUBLIC_KEY, Some(P521)) => Ok(PublicKeyAlgorithm::Ec(lc::NID_secp521r1)),
        _ => Err(Failure::UnsupportedAlgorithm),
    }
}

pub(super) fn check_cached_path_len(
    constraints: Option<BasicConstraints>,
    cached_path_len: c_long,
) -> Result<(), Failure> {
    let expected = if let Some((ca, length)) = constraints.and_then(|constraints| {
        constraints
            .path_len_constraint
            .map(|len| (constraints.ca, len))
    }) {
        if !ca {
            return Err(Failure::InvalidCertificate);
        }
        // The bound is well above our total path depth but ensures that an
        // older backend adding one to the cached c_long cannot overflow.
        c_long::from(u8::try_from(length).map_err(|_| Failure::LimitExceeded)?)
    } else {
        -1
    };
    if cached_path_len != expected {
        // In particular, never conflate an overflow sentinel with absence.
        return Err(Failure::InvalidCertificate);
    }
    Ok(())
}

pub(super) fn check_name_constraints(cert: &Certificate) -> Result<(), Failure> {
    // id-ce-nameConstraints (2.5.29.30).
    let oid =
        ObjectIdentifier::from_der_value(&[0x55, 0x1d, 30]).map_err(|_| Failure::BackendFailure)?;
    if let Some(extension) = cert
        .extension(oid)
        .map_err(|_| Failure::InvalidCertificate)?
    {
        check_name_constraints_der(extension.value)?;
    }
    Ok(())
}

const SEQUENCE: u32 = lc::CBS_ASN1_SEQUENCE as u32;
const CONTEXT: u32 = 0x80 << lc::CBS_ASN1_TAG_SHIFT;
const PERMITTED: u32 = CONTEXT | (lc::CBS_ASN1_CONSTRUCTED as u32);
const EXCLUDED: u32 = PERMITTED | 1;
const DNS_NAME: u32 = CONTEXT | 2;
const IP_ADDRESS: u32 = CONTEXT | 7;

fn check_name_constraints_der(mut der: &[u8]) -> Result<(), Failure> {
    let (tag, mut sets) = read_element(&mut der)?;
    if tag != SEQUENCE || sets.is_empty() || !der.is_empty() {
        return Err(Failure::InvalidCertificate);
    }
    // The permitted and excluded sets are implicitly tagged, optional and
    // ordered. Either one that is present must contain at least one subtree.
    let mut previous = None;
    while !sets.is_empty() {
        let (tag, mut subtrees) = read_element(&mut sets)?;
        if !matches!(tag, PERMITTED | EXCLUDED)
            || previous.is_some_and(|previous| previous >= tag)
            || subtrees.is_empty()
        {
            return Err(Failure::InvalidCertificate);
        }
        previous = Some(tag);
        while !subtrees.is_empty() {
            let (tag, mut subtree) = read_element(&mut subtrees)?;
            if tag != SEQUENCE {
                return Err(Failure::InvalidCertificate);
            }
            let (form, base) = read_element(&mut subtree)?;
            // The profile requires the default minimum (omitted in DER) and
            // an absent maximum. We do not send other forms to the matcher.
            if !subtree.is_empty() {
                return Err(Failure::NameConstraintViolation);
            }
            let supported = match form {
                DNS_NAME => core::str::from_utf8(base)
                    .is_ok_and(|name| valid_dns_name(name.strip_prefix('.').unwrap_or(name))),
                IP_ADDRESS => valid_ip_subtree(base),
                _ => false,
            };
            if !supported {
                return Err(Failure::NameConstraintViolation);
            }
        }
    }
    Ok(())
}

fn valid_ip_subtree(base: &[u8]) -> bool {
    if !matches!(base.len(), 8 | 32) {
        return false;
    }
    let (address, mask) = base.split_at(base.len() / 2);
    let mut suffix = false;
    for (&address_octet, &mask_octet) in address.iter().zip(mask) {
        let host_mask = !mask_octet;
        if (suffix && mask_octet != 0)
            || host_mask & host_mask.wrapping_add(1) != 0
            || address_octet & host_mask != 0
        {
            return false;
        }
        suffix |= host_mask != 0;
    }
    true
}

fn read_element<'a>(input: &mut &'a [u8]) -> Result<(u32, &'a [u8]), Failure> {
    let mut cbs = build_CBS(input);
    let mut tag = 0;
    let mut header_len = 0;
    // SAFETY: The CBS borrows the live slice; we need only the tag, header
    // length and amount consumed. All returned bytes come from Rust slices.
    if unsafe {
        lc::CBS_get_any_asn1_element(
            ptr::addr_of_mut!(cbs),
            ptr::null_mut(),
            ptr::addr_of_mut!(tag),
            ptr::addr_of_mut!(header_len),
        )
    } != 1
    {
        return Err(Failure::InvalidCertificate);
    }
    // SAFETY: cbs remains live and initialized after the call above.
    let remaining = unsafe { lc::CBS_len(&cbs) };
    let consumed = input
        .len()
        .checked_sub(remaining)
        .ok_or(Failure::BackendFailure)?;
    if header_len == 0 {
        return Err(Failure::BackendFailure);
    }
    let value = input
        .get(header_len..consumed)
        .ok_or(Failure::BackendFailure)?;
    *input = input.get(consumed..).ok_or(Failure::BackendFailure)?;
    Ok((tag, value))
}

pub(super) fn critical_eku(
    purpose: VerificationPurpose<'_>,
    parsed: Result<Option<Vec<ObjectIdentifier<'_>>>, Error>,
) -> Result<(), Failure> {
    if purpose == VerificationPurpose::PathOnly {
        return Err(Failure::CriticalExtension);
    }
    // The native TLS purpose check has already checked the requested use.
    required_nonempty(parsed).map(|_| ())
}

pub(super) fn critical_san(
    parsed: Result<Option<Vec<GeneralName<'_>>>, Error>,
) -> Result<(), Failure> {
    for name in required_nonempty(parsed)? {
        match name {
            GeneralName::DnsName(name) if valid_dns_name(name) => (),
            GeneralName::IpAddress(_) => (),
            GeneralName::DnsName(_) => return Err(Failure::InvalidCertificate),
            GeneralName::Other(_) => return Err(Failure::CriticalExtension),
        }
    }
    Ok(())
}

fn required_nonempty<T>(parsed: Result<Option<Vec<T>>, Error>) -> Result<Vec<T>, Failure> {
    parsed
        .map_err(|_| Failure::InvalidCertificate)?
        .filter(|values| !values.is_empty())
        .ok_or(Failure::InvalidCertificate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_uses_exact_algorithm_and_parameters() {
        for parameters in [None, Some(DER_NULL)] {
            assert_eq!(
                spki_algorithm(RSA_ENCRYPTION, parameters),
                Ok(PublicKeyAlgorithm::Rsa)
            );
        }
        for (parameters, nid) in [
            (P256, lc::NID_X9_62_prime256v1),
            (P384, lc::NID_secp384r1),
            (P521, lc::NID_secp521r1),
        ] {
            assert_eq!(
                spki_algorithm(ID_EC_PUBLIC_KEY, Some(parameters)),
                Ok(PublicKeyAlgorithm::Ec(nid))
            );
        }
        assert!(spki_algorithm(ID_EC_PUBLIC_KEY, None).is_err());
        assert!(spki_algorithm(ID_EC_PUBLIC_KEY, Some(DER_NULL)).is_err());
        assert!(spki_algorithm(ID_EC_PUBLIC_KEY, Some(&[0x06, 0x02, 0x2a, 0x03])).is_err());
        assert!(spki_algorithm(RSA_ENCRYPTION, Some(P256)).is_err());
        assert!(spki_algorithm(&[0x2a, 0x03], Some(DER_NULL)).is_err());
    }

    #[test]
    fn cached_path_len_must_match_bounded_typed_value() {
        let ca = |path_len_constraint| {
            Some(BasicConstraints {
                ca: true,
                path_len_constraint,
            })
        };
        assert_eq!(check_cached_path_len(None, -1), Ok(()));
        assert_eq!(check_cached_path_len(ca(Some(0)), 0), Ok(()));
        assert_eq!(check_cached_path_len(ca(Some(255)), 255), Ok(()));
        assert_eq!(
            check_cached_path_len(ca(Some(256)), 256),
            Err(Failure::LimitExceeded)
        );
        assert_eq!(
            check_cached_path_len(ca(Some(1)), -1),
            Err(Failure::InvalidCertificate)
        );
        assert_eq!(
            check_cached_path_len(ca(None), 0),
            Err(Failure::InvalidCertificate)
        );
        let end_entity = Some(BasicConstraints {
            ca: false,
            path_len_constraint: Some(0),
        });
        assert_eq!(
            check_cached_path_len(end_entity, 0),
            Err(Failure::InvalidCertificate)
        );
    }

    // These values exercise the independent syntax gate, not native path building.
    fn element(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut der = vec![tag, u8::try_from(contents.len()).unwrap()];
        der.extend_from_slice(contents);
        der
    }

    fn constraint(form: u8, base: &[u8]) -> Vec<u8> {
        element(0x30, &element(0xa0, &element(0x30, &element(form, base))))
    }

    #[test]
    fn name_constraints_accept_only_well_formed_dns_and_ip_subtrees() {
        for name in [b"example.test".as_slice(), b".example.test"] {
            assert_eq!(check_name_constraints_der(&constraint(0x82, name)), Ok(()));
        }
        let ipv4 = [192, 0, 2, 0, 255, 255, 255, 128];
        assert_eq!(check_name_constraints_der(&constraint(0x87, &ipv4)), Ok(()));
        let mut ipv6 = [0; 32];
        ipv6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        ipv6[16..20].fill(0xff);
        assert_eq!(check_name_constraints_der(&constraint(0x87, &ipv6)), Ok(()));
        for (form, base) in [
            (0x81, b"user@example.test".as_slice()),
            (0x86, b"example.test"),
            (0x82, b""),
            (0x82, b"*.example.test"),
            (0x82, b"example..test"),
            (0x87, &[192, 0, 2, 0]),
            (0x87, &[192, 0, 2, 0, 255, 0, 255, 0]),
            (0x87, &[192, 0, 2, 1, 255, 255, 255, 0]),
        ] {
            assert!(check_name_constraints_der(&constraint(form, base)).is_err());
        }
        assert!(check_name_constraints_der(&element(0x30, &[])).is_err());
        assert!(check_name_constraints_der(&element(0x30, &element(0xa0, &[]))).is_err());
    }

    #[test]
    fn name_constraints_require_ordered_sets_and_default_distances() {
        let base = element(0x82, b"example.test");
        let permitted = element(0xa0, &element(0x30, &base));
        let excluded = element(
            0xa1,
            &element(0x30, &element(0x82, b"internal.example.test")),
        );
        assert_eq!(
            check_name_constraints_der(&element(0x30, &[&permitted[..], &excluded].concat())),
            Ok(())
        );
        assert!(
            check_name_constraints_der(&element(0x30, &[&excluded[..], &permitted].concat()))
                .is_err()
        );
        assert!(
            check_name_constraints_der(&element(0x30, &[&permitted[..], &permitted].concat()))
                .is_err()
        );
        let maximum_one = element(0x81, &[1]);
        let subtree = element(0x30, &[base, maximum_one].concat());
        assert!(check_name_constraints_der(&element(0x30, &element(0xa0, &subtree))).is_err());
    }

    #[test]
    fn critical_usages_require_typed_nonempty_supported_values() {
        let server_auth = ObjectIdentifier::from_der_value(&[0x2b, 6, 1, 5, 5, 7, 3, 1]).unwrap();
        let eku = || Ok(Some(vec![server_auth]));
        let tls = VerificationPurpose::TlsServerDns("server.example.test");
        assert_eq!(critical_eku(tls, eku()), Ok(()));
        assert_eq!(
            critical_eku(VerificationPurpose::PathOnly, eku()),
            Err(Failure::CriticalExtension)
        );
        assert_eq!(
            critical_eku(tls, Ok(Some(Vec::new()))),
            Err(Failure::InvalidCertificate)
        );
        let names = vec![
            GeneralName::DnsName("server.example.test"),
            GeneralName::IpAddress("192.0.2.1".parse().unwrap()),
        ];
        assert_eq!(critical_san(Ok(Some(names))), Ok(()));
        assert_eq!(
            critical_san(Ok(Some(vec![GeneralName::DnsName(".example.test")]))),
            Err(Failure::InvalidCertificate)
        );
        assert_eq!(
            critical_san(Ok(Some(Vec::new()))),
            Err(Failure::InvalidCertificate)
        );
        assert_eq!(
            critical_san(Ok(Some(vec![GeneralName::Other(&[0x86, 0])]))),
            Err(Failure::CriticalExtension)
        );
    }
}
