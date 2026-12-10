// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use super::*;
use crate::rand::SystemRandom;
use crate::{rsa, signature};

const RSA_SPKI: &[u8] = include_bytes!("../../../tests/data/rsa_test_public_key_2048.x509");
const RSA_PRIVATE: &[u8] = include_bytes!("../../../tests/data/rsa_test_private_key_2048.p8");
const UNKNOWN_OID: &[u8] = &[0x2a, 3, 4];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 19];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 17];
// A positive serial larger than u128, including its leading sign octet.
const SERIAL: &[u8] = &[
    0, 0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut element = vec![tag];
    if value.len() < 128 {
        element.push(u8::try_from(value.len()).unwrap());
    } else {
        let bytes = value.len().to_be_bytes();
        let n = bytes.iter().position(|&byte| byte != 0).unwrap();
        element.push(0x80 | u8::try_from(bytes.len() - n).unwrap());
        element.extend_from_slice(&bytes[n..]);
    }
    element.extend_from_slice(value);
    element
}

fn seq(values: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &values.concat())
}

fn attribute(id: u8, tag: u8, value: &[u8]) -> Vec<u8> {
    seq(&[&tlv(6, &[0x55, 4, id]), &tlv(tag, value)])
}

fn cert_der(spki: &[u8], extensions: &[&[u8]]) -> Vec<u8> {
    let sig_alg = [
        0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11, 5, 0,
    ];
    let issuer = seq(&[&tlv(0x31, &attribute(3, 12, b"Issuer"))]);
    let subject_rdn = [attribute(11, 19, b"dev"), attribute(3, 12, b"example.test")].concat();
    let bmp = attribute(10, 30, &[0x03, 0xa9]); // BMPString, U+03A9
    let subject = seq(&[&tlv(0x31, &subject_rdn), &tlv(0x31, &bmp)]);
    let validity = seq(&[&tlv(23, b"500101000000Z"), &tlv(24, b"20500101000000Z")]);
    let extensions = if extensions.is_empty() {
        Vec::new()
    } else {
        tlv(0xa3, &seq(extensions))
    };
    let tbs = seq(&[
        &[0xa0, 3, 2, 1, 2], // v3
        &tlv(2, SERIAL),
        &sig_alg,
        &issuer,
        &validity,
        &subject,
        spki,
        &extensions,
    ]);
    // Syntactically valid fixture, not a signed or trusted certificate.
    seq(&[&tbs, &sig_alg, &[3, 2, 0, 1]])
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { &[1, 1, 0xff] } else { &[] };
    seq(&[&tlv(6, oid), critical, &tlv(4, value)])
}

#[test]
fn owns_der_and_inspects_names_serial_and_times() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Certificate>();
    let der = cert_der(RSA_SPKI, &[]);
    let cert = Certificate::from_der(&der.clone()).unwrap();
    let clone = cert.clone();
    assert_eq!(clone.as_der(), der);
    assert_eq!(clone.as_der().as_ptr(), cert.as_der().as_ptr());
    assert_eq!(cert.serial_number().unwrap(), SERIAL);
    let validity = cert.validity().unwrap();
    assert_eq!(validity.not_before, -631_152_000);
    assert_eq!(validity.not_after, 2_524_608_000);
    assert_eq!(
        cert.issuer().unwrap().rdns()[0].attributes()[0].value_bytes(),
        b"Issuer"
    );
    let subject = cert.subject().unwrap();
    assert_eq!(subject.rdns().len(), 2);
    let org = &subject.rdns()[1].attributes()[0];
    assert_eq!(org.value_der(), &[30, 2, 0x03, 0xa9]);
    assert_eq!(org.as_utf8().unwrap().as_deref(), Some("\u{03a9}"));
    let attrs = subject.rdns()[0].attributes();
    assert_eq!(attrs.len(), 2);
    assert_eq!(attrs[0].as_utf8().unwrap().as_deref(), Some("dev"));
    assert_eq!(attrs[1].oid().to_dotted_decimal().unwrap(), "2.5.4.3");
    assert_eq!(attrs[1].value_der(), tlv(12, b"example.test"));
}

#[test]
fn from_der_requires_a_complete_bounded_native_parse() {
    use crate::aws_lc::{ERR_put_error, ERR_LIB_X509};

    let der = cert_der(RSA_SPKI, &[]);
    let trailing = [&der[..], &[0]].concat();
    // An earlier caller's queue contents must not affect parse error classification.
    unsafe {
        ERR_put_error(
            ERR_LIB_X509,
            0,
            ERR_R_MALLOC_FAILURE,
            b"test\0".as_ptr().cast(),
            1,
        );
    }
    for input in [&[][..], &der[..der.len() - 1], &trailing] {
        assert_eq!(
            Certificate::from_der(input).unwrap_err().kind(),
            ErrorKind::MalformedInput
        );
        assert_eq!(unsafe { ERR_peek_error() }, 0);
    }
    assert_eq!(
        Certificate::from_der(&vec![0; MAX_CERT_DER + 1])
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );

    // AWS-LC accepts an indefinite-length outer SEQUENCE; inspection still
    // requires DER framing for slice-based reads and reports a normal error.
    let outer = DerReader::single(&der, SEQUENCE).unwrap();
    let ber = [&[0x30, 0x80][..], outer.value, &[0, 0]].concat();
    let accepted = Certificate::from_der(&ber).unwrap();
    assert_eq!(accepted.as_der(), ber);
    assert_eq!(
        accepted.public_key_der().unwrap_err().kind(),
        ErrorKind::MalformedInput
    );
}

#[test]
fn exported_rsa_spki_verifies_and_encrypts() {
    let message = b"message verified and encrypted with certificate SPKI";
    let cert = Certificate::from_der(&cert_der(RSA_SPKI, &[])).unwrap();
    let spki = cert.public_key_der().unwrap();
    assert_eq!(spki.as_ref(), RSA_SPKI);
    let key = signature::RsaKeyPair::from_pkcs8(RSA_PRIVATE).unwrap();
    let mut sig = vec![0; key.public_modulus_len()];
    key.sign(
        &signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        message,
        &mut sig,
    )
    .unwrap();
    signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, spki.as_ref())
        .verify(message, &sig)
        .unwrap();

    let public = rsa::PublicEncryptingKey::from_der(spki.as_ref()).unwrap();
    let encrypt = rsa::OaepPublicEncryptingKey::new(public).unwrap();
    let private = rsa::PrivateDecryptingKey::from_pkcs8(RSA_PRIVATE).unwrap();
    let decrypt = rsa::OaepPrivateDecryptingKey::new(private).unwrap();
    let mut ciphertext = vec![0; encrypt.ciphertext_size()];
    let mut plaintext = vec![0; decrypt.key_size_bytes()];
    let algorithm = &rsa::OAEP_SHA256_MGF1SHA256;
    let encrypted = encrypt
        .encrypt(algorithm, message, &mut ciphertext, None)
        .unwrap();
    assert_eq!(
        decrypt
            .decrypt(algorithm, encrypted, &mut plaintext, None)
            .unwrap(),
        message
    );
}

#[test]
fn exported_pss_spki_retains_restrictions() {
    let pss_oid = tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10]);
    let sha256 = seq(&[&tlv(6, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1]), &[5, 0]]);
    let mgf1 = seq(&[
        &tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 8]),
        &sha256,
    ]);
    let params = seq(&[&tlv(0xa0, &sha256), &tlv(0xa1, &mgf1), &[0xa2, 3, 2, 1, 32]]);
    let mut rsa_spki = DerReader::sequence(RSA_SPKI).unwrap();
    rsa_spki.read(SEQUENCE).unwrap();
    let bits = rsa_spki.read(BIT_STRING).unwrap().der;
    let expected = seq(&[&seq(&[&pss_oid, &params]), bits]);
    let cert = Certificate::from_der(&cert_der(&expected, &[])).unwrap();
    let spki = cert.public_key_der().unwrap();
    assert_eq!(spki.as_ref(), expected);
    assert_eq!(
        cert.subject_public_key_info()
            .unwrap()
            .algorithm()
            .parameters_der,
        Some(params.as_slice())
    );

    let key = signature::RsaKeyPair::from_pkcs8(RSA_PRIVATE).unwrap();
    let mut sig = vec![0; key.public_modulus_len()];
    let rng = SystemRandom::new();
    let message = b"certificate SPKI with hash and salt restrictions";
    key.sign(&signature::RSA_PSS_SHA256, &rng, message, &mut sig)
        .unwrap();
    signature::UnparsedPublicKey::new(&signature::RSA_PSS_2048_8192_SHA256, spki.as_ref())
        .verify(message, &sig)
        .unwrap();
    key.sign(&signature::RSA_PSS_SHA384, &rng, message, &mut sig)
        .unwrap();
    let sha384 = &signature::RSA_PSS_2048_8192_SHA384;
    signature::UnparsedPublicKey::new(sha384, RSA_SPKI)
        .verify(message, &sig)
        .unwrap();
    assert!(signature::UnparsedPublicKey::new(sha384, spki.as_ref())
        .verify(message, &sig)
        .is_err());
}

#[test]
fn unsupported_spki_keeps_absent_null_and_non_null_parameters_distinct() {
    let params = seq(&[&tlv(2, &[42]), &tlv(4, b"params")]);
    for expected in [None, Some(&[5, 0][..]), Some(params.as_slice())] {
        let identifier = seq(&[&tlv(6, UNKNOWN_OID), expected.unwrap_or_default()]);
        let spki = seq(&[&identifier, &tlv(3, &[7, 0xaa, 0x80])]);
        let cert = Certificate::from_der(&cert_der(&spki, &[])).unwrap();
        assert_eq!(cert.public_key_der().unwrap().as_ref(), spki);
        let info = cert.subject_public_key_info().unwrap();
        assert_eq!(info.as_der(), spki);
        assert_eq!(info.algorithm().oid.as_der_value(), UNKNOWN_OID);
        assert_eq!(info.algorithm().parameters_der, expected);
        assert_eq!(info.subject_public_key().bit_len(), 9);
    }
}

#[test]
fn extension_envelopes_and_typed_values() {
    let san = seq(&[
        &tlv(0x82, b"example.test"),
        &tlv(0x87, &[192, 0, 2, 1]),
        &tlv(0x81, b"user@example.test"),
    ]);
    let server_auth = [0x2b, 0x06, 1, 5, 5, 7, 3, 1];
    let der = cert_der(
        RSA_SPKI,
        &[
            &extension(BASIC_CONSTRAINTS, true, &seq(&[&[1, 1, 0xff], &[2, 1, 0]])),
            &extension(&[0x55, 0x1d, 15], true, &[3, 3, 7, 0x84, 0x80]),
            &extension(&[0x55, 0x1d, 37], false, &seq(&[&tlv(6, &server_auth)])),
            &extension(SUBJECT_ALT_NAME, false, &san),
            &extension(UNKNOWN_OID, true, &[5, 0]),
        ],
    );
    let cert = Certificate::from_der(&der).unwrap();
    let constraints = cert.basic_constraints().unwrap().unwrap();
    assert!(constraints.ca);
    assert_eq!(constraints.path_len_constraint, Some(0));
    let usage = cert.key_usage().unwrap().unwrap();
    assert!(usage.contains(KeyUsage::KEY_CERT_SIGN));
    assert!(usage.contains(KeyUsage::DECIPHER_ONLY));
    assert_eq!(
        cert.extended_key_usage().unwrap().unwrap()[0].as_der_value(),
        server_auth
    );
    let names = cert.subject_alt_names().unwrap().unwrap();
    assert_eq!(names[0], GeneralName::DnsName("example.test"));
    assert_eq!(
        names[1],
        GeneralName::IpAddress("192.0.2.1".parse().unwrap())
    );
    assert_eq!(
        names[2],
        GeneralName::Other(&tlv(0x81, b"user@example.test"))
    );
    let unknown = cert
        .extension(ObjectIdentifier::from_der_value(UNKNOWN_OID).unwrap())
        .unwrap()
        .unwrap();
    assert!(unknown.critical);
    assert_eq!(unknown.value, &[5, 0]);
    assert_eq!(cert.extensions().unwrap()[4], unknown);
}

#[test]
fn typed_extensions_distinguish_absence_duplication_and_malformed_values() {
    let absent = Certificate::from_der(&cert_der(RSA_SPKI, &[])).unwrap();
    assert!(absent.basic_constraints().unwrap().is_none());
    assert!(absent.subject_alt_names().unwrap().is_none());
    let invalid = extension(BASIC_CONSTRAINTS, false, &[0x30, 0, 0]);
    let valid = extension(BASIC_CONSTRAINTS, false, &[0x30, 0]);
    let malformed = Certificate::from_der(&cert_der(RSA_SPKI, &[&invalid])).unwrap();
    assert_eq!(
        malformed.basic_constraints().unwrap_err().kind(),
        ErrorKind::MalformedInput
    );
    assert_eq!(malformed.extensions().unwrap()[0].value, &[0x30, 0, 0]);
    let duplicate = Certificate::from_der(&cert_der(RSA_SPKI, &[&invalid, &valid])).unwrap();
    assert_eq!(duplicate.extensions().unwrap().len(), 2);
    assert_eq!(
        duplicate.basic_constraints().unwrap_err().kind(),
        ErrorKind::DuplicateExtension
    );
}
