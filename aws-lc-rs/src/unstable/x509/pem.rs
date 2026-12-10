// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use super::{Certificate, Error, ErrorKind, ErrorScope, MAX_CERT_DER};
use crate::aws_lc::{EVP_DecodeBase64, EVP_DecodedLength, EVP_EncodeBlock, EVP_EncodedLength};

const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const END: &[u8] = b"-----END CERTIFICATE-----";
const MAX_BASE64: usize = ((MAX_CERT_DER + 2) / 3) * 4;
const MAX_BUNDLE: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 64;

impl Certificate {
    /// Parses exactly one PEM `CERTIFICATE`. See [`parse_pem_certificates`] for the grammar.
    ///
    /// # Errors
    /// Rejects a missing, malformed, or second certificate, unexpected text,
    /// or a PEM input larger than 128 KiB.
    pub fn from_pem(input: &[u8]) -> Result<Self, Error> {
        if input.len() > 128 * 1024 {
            return Err(ErrorKind::LimitExceeded.into());
        }
        parse(input, 1)?
            .pop()
            .ok_or(ErrorKind::MalformedInput.into())
    }

    /// Encodes the retained certificate bytes with a `CERTIFICATE` label,
    /// LF line endings, and 64 base64 characters per full line.
    ///
    /// # Errors
    /// Returns an error if the encoding fails.
    pub fn to_pem(&self) -> Result<String, Error> {
        encode("CERTIFICATE", self.as_der())
    }
}

/// Parses one or more PEM `CERTIFICATE` blocks, in order. Boundary lines must
/// have exactly that label. LF and CRLF, blank lines, and spaces/tabs at either
/// end of a line are permitted. The last line need not end in a newline.
/// Other text (including comments, headers and other PEM labels) is rejected.
/// The body is padded standard base64; whitespace inside a nonblank line is invalid.
///
/// # Errors
/// Rejects an empty bundle or any malformed entry, without returning a partial
/// result. The input limit is 4 MiB, with at most 64 entries of 64 KiB decoded each.
pub fn parse_pem_certificates(input: &[u8]) -> Result<Vec<Certificate>, Error> {
    if input.len() > MAX_BUNDLE {
        return Err(ErrorKind::LimitExceeded.into());
    }
    parse(input, MAX_ENTRIES)
}

fn trim_line(mut line: &[u8]) -> &[u8] {
    while matches!(line.first(), Some(b' ' | b'\t')) {
        line = &line[1..];
    }
    while matches!(line.last(), Some(b' ' | b'\t')) {
        line = &line[..line.len() - 1];
    }
    line
}

fn parse(input: &[u8], limit: usize) -> Result<Vec<Certificate>, Error> {
    let mut bodies = Vec::new();
    let mut active: Option<Vec<u8>> = None;
    // Bound both the entry count and each encoded body before decoding any X509.
    for line in input.split_inclusive(|&c| c == b'\n') {
        let line = line
            .strip_suffix(b"\r\n")
            .or_else(|| line.strip_suffix(b"\n"))
            .unwrap_or(line);
        let line = trim_line(line);
        if line.is_empty() {
            continue;
        }
        match (&mut active, line) {
            (None, BEGIN) if bodies.len() < limit => active = Some(Vec::new()),
            (None, BEGIN) if limit != 1 => return Err(ErrorKind::LimitExceeded.into()),
            (Some(_), END) => bodies.push(active.take().ok_or(ErrorKind::MalformedInput)?),
            (Some(body), data)
                if data
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')) =>
            {
                if data.len() > MAX_BASE64 - body.len() {
                    return Err(ErrorKind::LimitExceeded.into());
                }
                body.extend_from_slice(data);
            }
            _ => return Err(ErrorKind::MalformedInput.into()),
        }
    }
    if active.is_some() || bodies.is_empty() {
        return Err(ErrorKind::MalformedInput.into());
    }
    let _scope = ErrorScope::new();
    bodies
        .iter()
        .map(|body| Certificate::from_der(&decode(body)?))
        .collect()
}

fn decode(body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut len = 0;
    if body.is_empty() || unsafe { EVP_DecodedLength(&mut len, body.len()) } != 1 {
        return Err(ErrorKind::MalformedInput.into());
    }
    let mut der = vec![0; len];
    // DecodedLength bounds the write including room for the final base64 quantum.
    if unsafe {
        EVP_DecodeBase64(
            der.as_mut_ptr(),
            &mut len,
            der.len(),
            body.as_ptr(),
            body.len(),
        )
    } != 1
    {
        return Err(ErrorKind::MalformedInput.into());
    }
    der.truncate(len);
    // EVP_DecodeBase64 checks padding placement, but ignores nonzero unused pad bits.
    let remainder = len % 3;
    if remainder != 0 {
        let mut last = [0; 5]; // four characters plus the terminating NUL
        unsafe {
            EVP_EncodeBlock(
                last.as_mut_ptr(),
                der[len - remainder..].as_ptr(),
                remainder,
            )
        };
        if !body.ends_with(&last[..4]) {
            return Err(ErrorKind::MalformedInput.into());
        }
    }
    Ok(der)
}

pub(super) fn encode(label: &str, der: &[u8]) -> Result<String, Error> {
    let _scope = ErrorScope::new();
    let mut capacity = 0;
    if unsafe { EVP_EncodedLength(&mut capacity, der.len()) } != 1 {
        return Err(ErrorKind::LimitExceeded.into());
    }
    // EncodedLength includes the terminating NUL required by EncodeBlock.
    let mut buf = vec![0; capacity];
    let len = unsafe { EVP_EncodeBlock(buf.as_mut_ptr(), der.as_ptr(), der.len()) };
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in buf.get(..len).ok_or(ErrorKind::BackendFailure)?.chunks(64) {
        pem.push_str(core::str::from_utf8(line).map_err(|_| ErrorKind::BackendFailure)?);
        pem.push('\n');
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    Ok(pem)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &[u8] = include_bytes!("../../../tests/data/x509/validation/root.der");
    const LEAF: &[u8] = include_bytes!("../../../tests/data/x509/validation/client.der");

    #[test]
    fn retains_der_and_pem_bundle_order() {
        let pem = Certificate::from_der(LEAF).unwrap().to_pem().unwrap();
        let root = encode("CERTIFICATE", ROOT).unwrap();
        let bundle = format!(" \t\r\n{}\n{root}", pem.replace('\n', "\r\n"));
        assert_eq!(
            Certificate::from_pem(pem.as_bytes()).unwrap().as_der(),
            LEAF
        );
        let certificates = parse_pem_certificates(bundle.as_bytes()).unwrap();
        drop(bundle);
        assert_eq!(certificates.len(), 2);
        assert_eq!(certificates[0].as_der(), LEAF);
        assert_eq!(certificates[1].as_der(), ROOT);
    }

    #[test]
    fn rejects_unexpected_text_trailing_blocks_and_malformed_bundles() {
        let pem = encode("CERTIFICATE", LEAF).unwrap();
        assert!(Certificate::from_pem(pem.repeat(2).as_bytes()).is_err());
        for input in [
            String::new(),
            format!("{pem}x"),
            format!("# comment\n{pem}"),
            format!("{pem}-----BEGIN CERTIFICATE-----"),
            pem.replace("END CERTIFICATE", "END X509 CERTIFICATE"),
            pem.replace("-----\n", "-----\x0b\n"),
            pem.replace('\n', "\r"),
            pem.replace("-----\n", "-----\n!"),
            format!("{pem}-----BEGIN CERTIFICATE-----\nAA=Z\n-----END CERTIFICATE-----"),
            format!("{pem}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"),
        ] {
            assert_eq!(
                parse_pem_certificates(input.as_bytes()).unwrap_err().kind(),
                ErrorKind::MalformedInput
            );
        }
        for invalid in [b"AA=A".as_slice(), b"AAA==", b"AA==AAAA", b"AB==", b"AAB="] {
            assert!(decode(invalid).is_err());
        }
    }

    #[test]
    fn limits_checked_before_decoding() {
        let empty = "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n";
        assert_eq!(
            parse_pem_certificates(empty.repeat(MAX_ENTRIES + 1).as_bytes())
                .unwrap_err()
                .kind(),
            ErrorKind::LimitExceeded
        );
        assert_eq!(
            parse_pem_certificates(&vec![0; MAX_BUNDLE + 1])
                .unwrap_err()
                .kind(),
            ErrorKind::LimitExceeded
        );
        assert_eq!(
            Certificate::from_pem(&vec![0; 128 * 1024 + 1])
                .unwrap_err()
                .kind(),
            ErrorKind::LimitExceeded
        );
    }
}
