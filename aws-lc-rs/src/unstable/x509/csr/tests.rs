// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use super::{
    Csr, CsrBuilder, CsrSigningKey, ErrorKind, Name, NameAttributeType, NameBuilder,
    RequestedExtension, SubjectAltName,
};
use crate::aws_lc::{
    d2i_X509_REQ, ASN1_STRING_get0_data, ASN1_STRING_length, ASN1_STRING_type, EVP_PKEY_cmp,
    NID_commonName, NID_countryName, NID_ecdsa_with_SHA512, NID_ext_req, NID_key_usage,
    NID_organizationName, NID_rsassaPss, NID_sha224WithRSAEncryption, NID_sha256WithRSAEncryption,
    NID_sha384WithRSAEncryption, NID_sha512WithRSAEncryption, NID_subject_alt_name, OBJ_obj2nid,
    OPENSSL_sk_pop, X509_ALGOR_get0, X509_EXTENSION_get_critical, X509_EXTENSION_get_data,
    X509_EXTENSION_get_object, X509_NAME_ENTRY_get_data, X509_NAME_ENTRY_get_object,
    X509_NAME_ENTRY_set, X509_NAME_entry_count, X509_NAME_get_entry, X509_REQ_get0_pubkey,
    X509_REQ_get0_signature, X509_REQ_get_attr_by_NID, X509_REQ_get_attr_count,
    X509_REQ_get_extensions, X509_REQ_get_subject_name, X509_REQ_get_version, X509_REQ_verify,
    ASN1_STRING, EVP_PKEY, OPENSSL_STACK, V_ASN1_PRINTABLESTRING, V_ASN1_UTF8STRING,
    X509_EXTENSION, X509_REQ,
};
use crate::digest::{
    SHA1_FOR_LEGACY_USE_ONLY, SHA224, SHA256, SHA384, SHA3_256, SHA512, SHA512_256,
};
use crate::ptr::LcPtr;
use crate::rsa::KeySize;
use crate::signature::{
    EcdsaCurve, EcdsaKeyPair, EcdsaSignatureFormat, EcdsaSigningAlgorithm, RsaKeyPair,
    RsaPssSaltLength, RsaSignatureEncoding, RsaSignaturePadding, ECDSA_P521_SHA1_ASN1,
    ECDSA_P521_SHA512_ASN1_SIGNING, ECDSA_P521_SHA512_FIXED_SIGNING, RSA_PKCS1_SHA384,
    RSA_PSS_SHA256,
};
use crate::unstable::x509::certificate::KeyUsage;
use core::ffi::c_int;
use core::ptr::{null, null_mut};
use core::slice;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn test_subject() -> Name {
    NameBuilder::new()
        .add(NameAttributeType::Country, "US")
        .unwrap()
        .add(NameAttributeType::Organization, "Example Caf\u{e9}")
        .unwrap()
        .add(NameAttributeType::CommonName, "example.com")
        .unwrap()
        .build()
}

fn test_san() -> RequestedExtension {
    RequestedExtension::subject_alt_name(
        &[
            SubjectAltName::DnsName("example.com"),
            SubjectAltName::IpAddress("192.0.2.1".parse().unwrap()),
            SubjectAltName::IpAddress("2001:db8::1".parse().unwrap()),
            SubjectAltName::Uri("urn:example:a,b"),
            SubjectAltName::Rfc822Name("admin@example.com"),
        ],
        false,
    )
    .unwrap()
}

fn test_key_usage() -> RequestedExtension {
    RequestedExtension::key_usage(
        KeyUsage::DECIPHER_ONLY | KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_AGREEMENT,
        true,
    )
    .unwrap()
}

fn reparse_and_verify(csr: &Csr, key: &LcPtr<EVP_PKEY>, nid: c_int) -> LcPtr<X509_REQ> {
    let der = csr.as_der();
    let mut input = der.as_ptr();
    let mut request =
        LcPtr::new(unsafe { d2i_X509_REQ(null_mut(), &mut input, der.len().try_into().unwrap()) })
            .unwrap();
    assert_eq!(input, der.as_ptr().wrapping_add(der.len()));
    assert_eq!(unsafe { X509_REQ_get_version(request.as_const_ptr()) }, 0);
    let public_key = unsafe { X509_REQ_get0_pubkey(request.as_const_ptr()) };
    assert!(!public_key.is_null());
    assert_eq!(unsafe { EVP_PKEY_cmp(public_key, key.as_const_ptr()) }, 1);
    assert_eq!(
        unsafe { X509_REQ_verify(request.as_mut_ptr(), public_key) },
        1
    );
    let mut algorithm = null();
    unsafe { X509_REQ_get0_signature(request.as_const_ptr(), null_mut(), &mut algorithm) };
    assert!(!algorithm.is_null());
    let mut oid = null();
    unsafe { X509_ALGOR_get0(&mut oid, null_mut(), null_mut(), algorithm) };
    assert_eq!(unsafe { OBJ_obj2nid(oid) }, nid);
    request
}

#[test]
fn p521_sha512_accepts_fixed_and_asn1_key_pairs() {
    for algorithm in [
        &ECDSA_P521_SHA512_ASN1_SIGNING,
        &ECDSA_P521_SHA512_FIXED_SIGNING,
    ] {
        let key = EcdsaKeyPair::generate(algorithm).unwrap();
        let csr = CsrBuilder::new(test_subject())
            .sign(CsrSigningKey::ecdsa(&key))
            .unwrap();
        let request = reparse_and_verify(&csr, key.evp_pkey(), NID_ecdsa_with_SHA512);
        let subject = unsafe { X509_REQ_get_subject_name(request.as_const_ptr()) };
        assert_eq!(unsafe { X509_NAME_entry_count(subject) }, 3);
        for (index, (nid, tag, value)) in [
            (NID_countryName, V_ASN1_PRINTABLESTRING, "US"),
            (NID_organizationName, V_ASN1_UTF8STRING, "Example Caf\u{e9}"),
            (NID_commonName, V_ASN1_UTF8STRING, "example.com"),
        ]
        .into_iter()
        .enumerate()
        {
            let index = c_int::try_from(index).unwrap();
            let entry = unsafe { X509_NAME_get_entry(subject, index) };
            assert!(!entry.is_null());
            assert_eq!(unsafe { X509_NAME_ENTRY_set(entry) }, index);
            let oid = unsafe { X509_NAME_ENTRY_get_object(entry) };
            assert_eq!(unsafe { OBJ_obj2nid(oid) }, nid);
            let data = unsafe { X509_NAME_ENTRY_get_data(entry) };
            assert_asn1_string(data, value.as_bytes());
            assert_eq!(unsafe { ASN1_STRING_type(data) }, tag);
        }
        assert_eq!(
            unsafe { X509_REQ_get_attr_count(request.as_const_ptr()) },
            0
        );
        assert_eq!(
            key.algorithm().signature_format(),
            algorithm.signature_format()
        );
    }
}

#[test]
fn rsa_pkcs1_and_pss_signatures_verify() {
    let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    for (digest, nid) in [
        (&SHA224, NID_sha224WithRSAEncryption),
        (&SHA256, NID_sha256WithRSAEncryption),
        (&SHA384, NID_sha384WithRSAEncryption),
        (&SHA512, NID_sha512WithRSAEncryption),
    ] {
        let encoding = RsaSignatureEncoding::get(RsaSignaturePadding::PKCS1, digest).unwrap();
        let pkcs1 = CsrBuilder::new(test_subject())
            .sign(CsrSigningKey::rsa(&key, encoding))
            .unwrap();
        reparse_and_verify(&pkcs1, key.evp_pkey(), nid);
    }

    for salt_len in [
        RsaPssSaltLength::Digest,
        RsaPssSaltLength::Max,
        RsaPssSaltLength::Custom(32),
    ] {
        let encoding = RSA_PSS_SHA256.with_pss_salt_length(salt_len);
        let csr = CsrBuilder::new(test_subject())
            .sign(CsrSigningKey::rsa(&key, &encoding))
            .unwrap();
        reparse_and_verify(&csr, key.evp_pkey(), NID_rsassaPss);
    }
    let custom = RSA_PSS_SHA256.with_pss_salt_length(RsaPssSaltLength::Custom(20));
    assert_eq!(
        CsrBuilder::new(test_subject())
            .sign(CsrSigningKey::rsa(&key, &custom))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidParameter
    );
}

#[test]
fn typed_extensions_are_encoded_in_one_attribute() {
    let key = EcdsaKeyPair::generate(&ECDSA_P521_SHA512_FIXED_SIGNING).unwrap();
    let mut builder = CsrBuilder::new(Name::default());
    builder
        .add_extension(test_san())
        .unwrap()
        .add_extension(test_key_usage())
        .unwrap();
    for duplicate in [test_san(), test_key_usage()] {
        assert_eq!(
            builder.add_extension(duplicate).unwrap_err().kind(),
            ErrorKind::DuplicateExtension
        );
    }
    let csr = builder.sign(CsrSigningKey::ecdsa(&key)).unwrap();
    let request = reparse_and_verify(&csr, key.evp_pkey(), NID_ecdsa_with_SHA512);
    let subject = unsafe { X509_REQ_get_subject_name(request.as_const_ptr()) };
    assert_eq!(unsafe { X509_NAME_entry_count(subject) }, 0);
    assert_eq!(
        unsafe { X509_REQ_get_attr_count(request.as_const_ptr()) },
        1
    );
    assert_eq!(
        unsafe { X509_REQ_get_attr_by_NID(request.as_const_ptr(), NID_ext_req, -1) },
        0
    );

    // X509_REQ_get_extensions returns both a new stack and owned elements.
    let mut stack = LcPtr::<OPENSSL_STACK>::new(
        unsafe { X509_REQ_get_extensions(request.as_const_ptr()) }.cast(),
    )
    .unwrap();
    let mut extensions = Vec::new();
    while let Ok(extension) =
        LcPtr::<X509_EXTENSION>::new(unsafe { OPENSSL_sk_pop(stack.as_mut_ptr()) }.cast())
    {
        extensions.push(extension);
    }
    assert_eq!(extensions.len(), 2);
    assert_extension(
        &extensions[1],
        NID_subject_alt_name,
        false,
        &[
            b"\x30\x49\x82\x0bexample.com\x87\x04\xc0\x00\x02\x01".as_slice(),
            b"\x87\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
            b"\x86\x0furn:example:a,b\x81\x11admin@example.com",
        ]
        .concat(),
    );
    // Bits 0, 4, and 8 are set. The final byte has seven unused bits.
    assert_extension(&extensions[0], NID_key_usage, true, b"\x03\x03\x07\x88\x80");
}

fn assert_extension(extension: &LcPtr<X509_EXTENSION>, nid: c_int, critical: bool, der: &[u8]) {
    let extension = extension.as_const_ptr();
    let oid = unsafe { X509_EXTENSION_get_object(extension) };
    assert_eq!(unsafe { OBJ_obj2nid(oid) }, nid);
    assert_eq!(
        unsafe { X509_EXTENSION_get_critical(extension) },
        c_int::from(critical)
    );
    assert_asn1_string(unsafe { X509_EXTENSION_get_data(extension) }, der);
}

fn assert_asn1_string(data: *const ASN1_STRING, expected: &[u8]) {
    assert!(!data.is_null());
    let len = usize::try_from(unsafe { ASN1_STRING_length(data) }).unwrap();
    let bytes = unsafe { ASN1_STRING_get0_data(data) };
    assert!(!bytes.is_null());
    assert_eq!(unsafe { slice::from_raw_parts(bytes, len) }, expected);
}

#[test]
fn rejects_invalid_names_and_extensions() {
    for value in ["", "us", "U1", "USA"] {
        assert_eq!(
            Name::builder()
                .add(NameAttributeType::Country, value)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );
    }
    for value in ["", "a\0b", "a\nb"] {
        assert_eq!(
            Name::builder()
                .add(NameAttributeType::CommonName, value)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );
    }
    let utf8 = "\u{e9}".repeat(64);
    let mut name = Name::builder();
    for _ in 0..64 {
        name = name.add(NameAttributeType::CommonName, &utf8).unwrap();
    }
    assert_eq!(
        name.add(NameAttributeType::CommonName, "another")
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    assert_eq!(
        Name::builder()
            .add(NameAttributeType::CommonName, &format!("{utf8}a"))
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );

    for value in ["", "\u{e9}.example.com", "a\0b", "a b", "a\nb"] {
        assert_eq!(
            RequestedExtension::subject_alt_name(&[SubjectAltName::DnsName(value)], false)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );
    }
    assert_eq!(
        RequestedExtension::subject_alt_name(&[], false)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidParameter
    );
    assert_eq!(
        RequestedExtension::subject_alt_name(&[SubjectAltName::DnsName("example.com"); 129], false)
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    assert_eq!(
        RequestedExtension::subject_alt_name(&[SubjectAltName::Uri(&"a".repeat(2049))], false)
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    for usage in [
        KeyUsage::ENCIPHER_ONLY,
        KeyUsage::DECIPHER_ONLY,
        KeyUsage::ENCIPHER_ONLY | KeyUsage::DIGITAL_SIGNATURE,
    ] {
        assert_eq!(
            RequestedExtension::key_usage(usage, true)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );
    }
}

#[test]
fn rejects_digests_outside_the_allowlist() {
    let rsa = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    for digest in [&SHA1_FOR_LEGACY_USE_ONLY, &SHA3_256, &SHA512_256] {
        for padding in [RsaSignaturePadding::PKCS1, RsaSignaturePadding::PSS] {
            // The public signing selector already rejects SHA-1. Exercise the CSR check
            // independently of that selector.
            let encoding = RsaSignatureEncoding::new(digest, padding);
            assert_eq!(
                CsrBuilder::new(test_subject())
                    .sign(CsrSigningKey::rsa(&rsa, &encoding))
                    .unwrap_err()
                    .kind(),
                ErrorKind::UnsupportedAlgorithm
            );
        }
    }

    // SHA-1 is not a public signing choice for ECDSA either.
    for algorithm in [
        &EcdsaSigningAlgorithm(ECDSA_P521_SHA1_ASN1),
        EcdsaSigningAlgorithm::get(EcdsaCurve::P521, &SHA3_256, EcdsaSignatureFormat::ASN1)
            .unwrap(),
        EcdsaSigningAlgorithm::get(EcdsaCurve::P521, &SHA512_256, EcdsaSignatureFormat::ASN1)
            .unwrap(),
    ] {
        let key = EcdsaKeyPair::generate(algorithm).unwrap();
        assert_eq!(
            CsrBuilder::new(test_subject())
                .sign(CsrSigningKey::ecdsa(&key))
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedAlgorithm
        );
    }
}

#[test]
#[ignore = "requires the OpenSSL CLI on PATH"]
fn openssl_independently_reparses_and_verifies_requests() {
    let ec_key = EcdsaKeyPair::generate(&ECDSA_P521_SHA512_FIXED_SIGNING).unwrap();
    let mut builder = CsrBuilder::new(test_subject());
    builder
        .add_extension(test_san())
        .unwrap()
        .add_extension(test_key_usage())
        .unwrap();
    let ec = builder.sign(CsrSigningKey::ecdsa(&ec_key)).unwrap();
    let text = openssl_req(ec.to_pem().unwrap().as_bytes(), "PEM");
    for field in [
        "Signature Algorithm: ecdsa-with-SHA512",
        "ASN1 OID: secp521r1",
        "DNS:example.com",
        "IP Address:192.0.2.1",
        "URI:urn:example:a,b",
        "email:admin@example.com",
        "X509v3 Key Usage: critical",
        "Digital Signature, Key Agreement, Decipher Only",
    ] {
        assert!(text.contains(field), "missing {field}:\n{text}");
    }

    let rsa_key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let pkcs1 = CsrBuilder::new(test_subject())
        .sign(CsrSigningKey::rsa(&rsa_key, &RSA_PKCS1_SHA384))
        .unwrap();
    let text = openssl_req(pkcs1.as_der(), "DER");
    assert!(
        text.contains("Signature Algorithm: sha384WithRSAEncryption"),
        "{text}"
    );
    let files = OpenSslFiles::new();
    // For 2048-bit RSA and SHA-256, the maximum is 256 - 32 - 2 = 222 bytes.
    for (salt_len, expected_len) in [(RsaPssSaltLength::Digest, 32), (RsaPssSaltLength::Max, 222)] {
        let encoding = RSA_PSS_SHA256.with_pss_salt_length(salt_len);
        let der = CsrBuilder::new(test_subject())
            .sign(CsrSigningKey::rsa(&rsa_key, &encoding))
            .unwrap()
            .into_der();
        let text = openssl_req(&der, "DER");
        for field in [
            "Signature Algorithm: rsassaPss",
            "Hash Algorithm: sha256",
            "Mask Algorithm: mgf1 with sha256",
            &format!("Salt Length: 0x{expected_len:02X}"),
        ] {
            assert!(text.contains(field), "missing {field}:\n{text}");
        }
        verify_pss_salt_length(&files.0, &der, expected_len);
    }
}

fn openssl_req(input: &[u8], format: &str) -> String {
    let output = openssl_output(
        Command::new("openssl").args(["req", "-inform", format, "-noout", "-verify", "-text"]),
        input,
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The diagnostic stream varies by version, and some versions exit zero on failure.
    let verified = text
        .lines()
        .chain(stderr.lines())
        .any(|line| line.ends_with("verify OK"));
    assert!(
        output.status.success() && verified,
        "{}\n{stderr}\n{text}",
        output.status
    );
    text
}

fn verify_pss_salt_length(directory: &Path, der: &[u8], expected_len: usize) {
    let public_key = openssl_output(
        Command::new("openssl").args(["req", "-inform", "DER", "-noout", "-pubkey"]),
        der,
    );
    assert!(
        public_key.status.success(),
        "{}",
        String::from_utf8_lossy(&public_key.stderr)
    );
    let (signed_data, signature) = signed_parts(der);
    std::fs::write(directory.join("public.pem"), public_key.stdout).unwrap();
    std::fs::write(directory.join("signature.bin"), signature).unwrap();

    // Verify the original signature outside the CSR verifier, forcing the exact salt length
    // rather than letting OpenSSL recover it or relying on the AlgorithmIdentifier.
    for (len, verified) in [(expected_len, true), (expected_len - 1, false)] {
        let output = openssl_output(
            Command::new("openssl").current_dir(directory).args([
                "dgst",
                "-sha256",
                "-verify",
                "public.pem",
                "-signature",
                "signature.bin",
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_mgf1_md:sha256",
                "-sigopt",
                &format!("rsa_pss_saltlen:{len}"),
            ]),
            signed_data,
        );
        assert_eq!(
            output.status.success(),
            verified,
            "salt length {len}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

fn signed_parts(der: &[u8]) -> (&[u8], &[u8]) {
    use crate::aws_lc::{
        CBS_data, CBS_get_asn1, CBS_get_asn1_element, CBS_len, CBS_ASN1_BITSTRING,
        CBS_ASN1_SEQUENCE, CBS_ASN1_TAG,
    };
    use crate::cbs::build_CBS;

    let mut input = build_CBS(der);
    let mut request = build_CBS(&[]);
    let mut signed = build_CBS(&[]);
    let mut signature = build_CBS(&[]);
    let sequence = CBS_ASN1_SEQUENCE as CBS_ASN1_TAG;
    // Extract the original CertificationRequestInfo TLV and signature contents without
    // re-encoding either. Skip the signature AlgorithmIdentifier.
    unsafe {
        assert_eq!(CBS_get_asn1(&mut input, &mut request, sequence), 1);
        assert_eq!(CBS_len(&input), 0);
        assert_eq!(CBS_get_asn1_element(&mut request, &mut signed, sequence), 1);
        assert_eq!(CBS_get_asn1(&mut request, null_mut(), sequence), 1);
        assert_eq!(
            CBS_get_asn1(
                &mut request,
                &mut signature,
                CBS_ASN1_BITSTRING as CBS_ASN1_TAG
            ),
            1
        );
        assert_eq!(CBS_len(&request), 0);
        let signature = slice::from_raw_parts(CBS_data(&signature), CBS_len(&signature));
        assert_eq!(signature[0], 0); // No unused bits.
        (
            slice::from_raw_parts(CBS_data(&signed), CBS_len(&signed)),
            &signature[1..],
        )
    }
}

fn openssl_output(command: &mut Command, input: &[u8]) -> Output {
    let mut child = command
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run the OpenSSL CLI");
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

struct OpenSslFiles(PathBuf);

impl OpenSslFiles {
    fn new() -> Self {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let path = std::env::temp_dir().join(format!(
            "aws-lc-rs-csr-{}-{}",
            std::process::id(),
            timestamp.as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for OpenSslFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
