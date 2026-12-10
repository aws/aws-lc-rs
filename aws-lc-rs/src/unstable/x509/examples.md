# Examples

Build trust stores from locally configured anchors; no system trust is loaded.
Peer-supplied issuer certificates are untrusted candidates. Supply the verification
time explicitly. These examples use `Revocation::NotChecked` and do not check
revocation.

## TLS client: map the matched anchor to an application role

[`TlsClient`](verify::VerificationPurpose::TlsClient) checks certificate purpose,
not client identity or private-key possession. The application's
`authenticate_peer` must match the expected client identity and confirm that the
TLS stack authenticated the same leaf in the current handshake, including proof
of possession. Only then look up the role and apply it to the requested operation.
Build the role map alongside the trust store: an [`AnchorId`](verify::AnchorId)
is local to its snapshot, even if a later snapshot contains the same CA.

```rust,no_run
use aws_lc_rs::unstable::x509::{
    verify::{AnchorId, Revocation, TrustStore, VerificationPolicy, VerificationPurpose},
    Certificate,
};
use std::{collections::HashMap, error::Error, time::SystemTime};

#[derive(Clone, Copy)]
enum Role {
    Reader,
    Writer,
}

struct ClientTrust {
    store: TrustStore,
    roles: HashMap<AnchorId, Role>,
}

impl ClientTrust {
    fn new(reader_ca: &Certificate, writer_ca: &Certificate) -> Result<Self, Box<dyn Error>> {
        let mut builder = TrustStore::builder();
        let roles = HashMap::from([
            (builder.add_anchor(reader_ca)?, Role::Reader),
            (builder.add_anchor(writer_ca)?, Role::Writer),
        ]);
        Ok(Self {
            store: builder.build(),
            roles,
        })
    }

    fn client_role(
        &self,
        leaf: &Certificate,
        intermediates: &[Certificate],
        time: SystemTime,
        authenticate_peer: impl FnOnce(&Certificate) -> Result<(), Box<dyn Error>>,
    ) -> Result<Role, Box<dyn Error>> {
        let policy =
            VerificationPolicy::new(VerificationPurpose::TlsClient, Revocation::NotChecked)?;
        let path = self.store.verify(leaf, intermediates, &policy, time)?;
        authenticate_peer(path.leaf())?;
        self.roles
            .get(&path.anchor_id())
            .copied()
            .ok_or_else(|| "unmapped trust anchor".into())
    }
}
```

## Extract an RSA key from a certificate's SPKI

[`Certificate::public_key_der`] returns the full original `SubjectPublicKeyInfo`
(SPKI), including its algorithm identifier and parameters. Pass the full SPKI,
not just the RSA key bits, to the receiving API. Before encrypting to the key,
validate the recipient's certificate and authorize that use; importing the key
does neither.

```rust,no_run
use aws_lc_rs::{rsa::PublicEncryptingKey, unstable::x509::Certificate};
use std::error::Error;

fn rsa_encrypting_key(leaf: &Certificate) -> Result<PublicEncryptingKey, Box<dyn Error>> {
    let spki = leaf.public_key_der()?;
    Ok(PublicEncryptingKey::from_der(spki.as_ref())?)
}
```

## Path-only validation with a key distribution profile

This is an illustrative policy agreed by the peers, not a TR-34 implementation.
The application supplies a configured trust store and the expected role, issuing
CA certificate, serial number, and role-specific EKU from local configuration.
This example matches the issuer Name by exact DER, not by general X.509 name
equality, and pins the actual issuing certificate so a same-name CA does not
match. Use the serial INTEGER's contents, without tag or length and with any
leading sign octet intact.

A key distribution host (KDH) leaf must have `digitalSignature` Key Usage (KU);
a key receiving device (KRD) leaf must have `keyEncipherment`. The leaf must list
the configured role's Extended Key Usage (EKU). Each selected CA, including the
anchor, may omit EKU but must list the role's OID if EKU is present.
`anyExtendedKeyUsage` is not a substitute. [`PathOnly`](verify::VerificationPurpose::PathOnly)
rejects critical EKU anywhere on the selected path.

```rust,no_run
use aws_lc_rs::unstable::x509::{
    certificate::{KeyUsage, ObjectIdentifier},
    verify::{Revocation, TrustStore, VerificationPolicy, VerificationPurpose, VerifiedPath},
    Certificate,
};
use std::{error::Error, time::SystemTime};

enum KeyRole {
    Kdh,
    Krd,
}

struct PeerProfile<'a> {
    role: KeyRole,
    issuing_ca: &'a Certificate,
    serial: &'a [u8],
    eku: ObjectIdentifier<'a>,
}

fn check_peer_certificate(
    store: &TrustStore,
    leaf: &Certificate,
    intermediates: &[Certificate],
    time: SystemTime,
    expected: &PeerProfile<'_>,
) -> Result<VerifiedPath, Box<dyn Error>> {
    let policy = VerificationPolicy::new(VerificationPurpose::PathOnly, Revocation::NotChecked)?;
    let path = store.verify(leaf, intermediates, &policy, time)?;
    let leaf = path.leaf();
    if path.chain().get(1).map(Certificate::as_der) != Some(expected.issuing_ca.as_der())
        || leaf.issuer()?.as_der() != expected.issuing_ca.subject()?.as_der()
        || leaf.serial_number()? != expected.serial
    {
        return Err("unexpected issuer or serial number".into());
    }

    let required_ku = match expected.role {
        KeyRole::Kdh => KeyUsage::DIGITAL_SIGNATURE,
        KeyRole::Krd => KeyUsage::KEY_ENCIPHERMENT,
    };
    if !leaf.key_usage()?.is_some_and(|ku| ku.contains(required_ku)) {
        return Err("leaf KU does not permit the role".into());
    }

    for (depth, cert) in path.chain().iter().enumerate() {
        match cert.extended_key_usage()? {
            None if depth != 0 => {}
            Some(ekus) if ekus.contains(&expected.eku) => {}
            _ => return Err("EKU does not permit the role".into()),
        }
    }
    Ok(path)
}
```

A passing profile check selects the expected certificate; it does not
prove possession or authorize a key transfer. Bind the exact certificate to the
protocol exchange, verify the required proofs and message authentication, and
apply the application's authorization policy separately.
