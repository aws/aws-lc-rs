// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use aws_lc_rs::unstable::x509::certificate::KeyUsage;
use aws_lc_rs::unstable::x509::verify::{
    AnchorId, Revocation, TrustStore, VerificationError, VerificationErrorKind as Failure,
    VerificationPolicy, VerificationPurpose as Purpose, VerifiedPath,
};
use aws_lc_rs::unstable::x509::{Certificate, ErrorKind};
use std::slice::from_ref;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LEAF_NOT_AFTER: u64 = 2_272_147_200; // 2042-01-01 00:00:00 UTC
const SERVER_NAME: &str = "server.example.test";
const SERVER: Purpose<'_> = Purpose::TlsServerDns(SERVER_NAME);

macro_rules! cert {
    ($name:literal) => {
        Certificate::from_der(include_bytes!(concat!(
            "data/x509/validation/",
            $name,
            ".der"
        )))
        .expect(concat!("invalid fixture: ", $name))
    };
}

fn single_anchor(anchor: &Certificate) -> (TrustStore, AnchorId) {
    let mut builder = TrustStore::builder();
    let id = builder.add_anchor(anchor).unwrap();
    (builder.build(), id)
}

fn policy(purpose: Purpose<'_>) -> VerificationPolicy<'_> {
    VerificationPolicy::new(purpose, Revocation::NotChecked).unwrap()
}

fn at(unix_seconds: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(unix_seconds))
        .unwrap()
}

fn check_time() -> SystemTime {
    at(1_767_225_600) // 2026-01-01 00:00:00 UTC
}

fn assert_path(path: &VerifiedPath, anchor: &AnchorId, expected_chain: &[&Certificate]) {
    assert_eq!(&path.anchor_id(), anchor);
    assert_eq!(path.leaf().as_der(), expected_chain[0].as_der());
    assert_eq!(
        path.anchor().as_der(),
        expected_chain.last().unwrap().as_der()
    );
    assert_eq!(path.chain().len(), expected_chain.len());
    for (at_depth, expected) in path.chain().iter().zip(expected_chain) {
        assert_eq!(at_depth.as_der(), expected.as_der());
    }
}

fn assert_failure(result: Result<VerifiedPath, VerificationError>, kind: Failure, depth: usize) {
    let error = result.unwrap_err();
    assert_eq!(error.kind(), kind, "{error}");
    assert_eq!(error.depth(), Some(depth), "{error}");
}

#[test]
fn tls_server_matches_literal_dns_san_without_cn_or_wildcard_fallback() {
    let root = cert!("root");
    let server = cert!("server");
    let no_cn = cert!("server-no-cn");
    let cn_only = cert!("server-cn-only");
    let intermediates = [cert!("intermediate")];
    let (store, id) = single_anchor(&root);

    for leaf in [&server, &no_cn] {
        let path = store
            .verify(
                leaf,
                &intermediates,
                &policy(Purpose::TlsServerDns("SERVER.example.TEST")),
                check_time(),
            )
            .unwrap();
        assert_path(&path, &id, &[leaf, &intermediates[0], &root]);
    }

    for (leaf, name) in [
        (&server, "wrong-cn.example.test"),
        (&server, "foo.wild.example.test"),
        (&server, "wrong.example.test"),
        (&cn_only, SERVER_NAME),
    ] {
        assert_failure(
            store.verify(
                leaf,
                &intermediates,
                &policy(Purpose::TlsServerDns(name)),
                check_time(),
            ),
            Failure::NameMismatch,
            0,
        );
    }
}

#[test]
fn tls_server_matches_binary_ipv4_and_ipv6_sans_only() {
    let server = cert!("server");
    let dns_only = cert!("server-no-cn");
    let intermediates = [cert!("intermediate")];
    let (store, _) = single_anchor(&cert!("root"));
    let ip_policy = |ip: &str| policy(Purpose::TlsServerIp(ip.parse().unwrap()));

    for ip in ["192.0.2.10", "2001:db8::10"] {
        store
            .verify(&server, &intermediates, &ip_policy(ip), check_time())
            .unwrap();
    }
    for (leaf, ip) in [
        (&server, "192.0.2.11"),
        (&server, "2001:db8::11"),
        (&server, "::ffff:192.0.2.10"),
        (&dns_only, "192.0.2.99"),
        (&dns_only, "2001:db8::99"),
    ] {
        assert_failure(
            store.verify(leaf, &intermediates, &ip_policy(ip), check_time()),
            Failure::NameMismatch,
            0,
        );
    }
}

#[test]
fn tls_client_and_server_check_the_requested_purpose() {
    let root = cert!("root");
    let client = cert!("client");
    let server = cert!("server");
    let intermediates = [cert!("intermediate")];
    let (store, id) = single_anchor(&root);
    let tls_client = policy(Purpose::TlsClient);
    let tls_server = policy(SERVER);
    let time = check_time();

    assert!(client.subject_alt_names().unwrap().is_none());
    let path = store
        .verify(&client, &intermediates, &tls_client, time)
        .unwrap();
    assert_path(&path, &id, &[&client, &intermediates[0], &root]);
    assert_failure(
        store.verify(&server, &intermediates, &tls_client, time),
        Failure::InvalidPurpose,
        0,
    );
    assert_failure(
        store.verify(&client, &intermediates, &tls_server, time),
        Failure::InvalidPurpose,
        0,
    );
}

#[test]
fn path_only_checks_trust_without_enforcing_tls_identity_or_purpose() {
    let root = cert!("root");
    let intermediate = cert!("intermediate");
    let intermediates = from_ref(&intermediate);
    let cn_only = cert!("server-cn-only");
    let client = cert!("client");
    let (store, id) = single_anchor(&root);
    let path_only = policy(Purpose::PathOnly);
    let tls_server = policy(SERVER);
    let tls_client = policy(Purpose::TlsClient);
    let time = check_time();

    for leaf in [&cn_only, &client] {
        let path = store.verify(leaf, intermediates, &path_only, time).unwrap();
        assert_path(&path, &id, &[leaf, &intermediate, &root]);
    }
    assert_failure(
        store.verify(&cn_only, intermediates, &tls_server, time),
        Failure::NameMismatch,
        0,
    );
    assert_failure(
        store.verify(&cn_only, intermediates, &tls_client, time),
        Failure::InvalidPurpose,
        0,
    );
    assert_failure(
        store.verify(&cn_only, intermediates, &path_only, at(1_640_995_199)),
        Failure::NotYetValid,
        0,
    );
    assert_failure(
        store.verify(&intermediate, &[], &path_only, time),
        Failure::InvalidCa,
        0,
    );
    let untrusted = single_anchor(&cert!("root-alternate")).0;
    assert_eq!(
        untrusted
            .verify(&client, intermediates, &path_only, time)
            .unwrap_err()
            .kind(),
        Failure::Untrusted,
    );
}

#[test]
fn path_only_accepts_key_encipherment_without_tls_digital_signature() {
    let root = cert!("root");
    let intermediate = cert!("intermediate");
    let leaf = cert!("server-key-encipherment");
    let (store, id) = single_anchor(&root);
    let time = check_time();
    assert_eq!(leaf.key_usage().unwrap(), Some(KeyUsage::KEY_ENCIPHERMENT));

    let path = store
        .verify(
            &leaf,
            from_ref(&intermediate),
            &policy(Purpose::PathOnly),
            time,
        )
        .unwrap();
    assert_path(&path, &id, &[&leaf, &intermediate, &root]);
    assert_failure(
        store.verify(&leaf, from_ref(&intermediate), &policy(SERVER), time),
        Failure::InvalidPurpose,
        0,
    );
}

#[test]
fn trust_snapshot_reports_the_exact_configured_anchor_der() {
    let root = cert!("root");
    let reissued = cert!("root-reissued");
    let intermediate = cert!("intermediate");
    let server = cert!("server");
    let tls = policy(SERVER);
    let time = check_time();
    assert_eq!(
        root.subject().unwrap().as_der(),
        reissued.subject().unwrap().as_der()
    );
    assert_eq!(
        root.public_key_der().unwrap().as_ref(),
        reissued.public_key_der().unwrap().as_ref()
    );
    assert_ne!(root.as_der(), reissued.as_der());

    let mut builder = TrustStore::builder();
    let root_id = builder.add_anchor(&root).unwrap();
    assert_eq!(
        builder.add_anchor(cert!("root")).unwrap_err().kind(),
        ErrorKind::DuplicateAnchor
    );
    let original = builder.build();

    let (independent, independent_id) = single_anchor(&cert!("root"));
    assert_ne!(independent_id, root_id);
    let candidates = [intermediate.clone(), root.clone(), cert!("root-alternate")];
    let path = independent
        .verify(&server, &candidates, &tls, time)
        .unwrap();
    assert_path(&path, &independent_id, &[&server, &intermediate, &root]);

    let mut overlapping = TrustStore::builder();
    let overlapping_root_id = overlapping.add_anchor(&root).unwrap();
    let overlapping_reissued_id = overlapping.add_anchor(&reissued).unwrap();
    assert_ne!(overlapping_root_id, overlapping_reissued_id);
    let lookalike = single_anchor(&cert!("root-lookalike")).0;
    assert_eq!(
        lookalike
            .verify(&server, &candidates, &tls, time)
            .unwrap_err()
            .kind(),
        Failure::Untrusted
    );

    let (new_path, reissued_id) = {
        let (replacement, replacement_id) = single_anchor(&reissued);
        // The original certificate is presented, but only its reissue is trusted.
        (
            replacement
                .verify(&server, &candidates, &tls, time)
                .unwrap(),
            replacement_id,
        )
    };
    assert_path(
        &new_path,
        &reissued_id,
        &[&server, &intermediate, &reissued],
    );

    let path = original
        .clone()
        .verify(&server, &candidates, &tls, time)
        .unwrap();
    assert_path(&path, &root_id, &[&server, &intermediate, &root]);
}

#[test]
fn partial_chain_requires_opt_in_and_a_configured_ca() {
    let server = cert!("server");
    let intermediate = cert!("intermediate");
    let tls = policy(SERVER);
    let time = check_time();
    let (store, id) = single_anchor(&intermediate);
    for candidates in [&[][..], from_ref(&intermediate)] {
        let error = store.verify(&server, candidates, &tls, time).unwrap_err();
        assert_eq!(error.kind(), Failure::Untrusted);
    }

    let partial = tls.with_partial_chain();
    let path = store.verify(&server, &[], &partial, time).unwrap();
    assert_path(&path, &id, &[&server, &intermediate]);

    // Registration does not prevent this CA from serving as an intermediate
    // when default verification can continue to a self-signed root.
    let root = cert!("root");
    let mut builder = TrustStore::builder();
    builder.add_anchor(&intermediate).unwrap();
    let root_id = builder.add_anchor(&root).unwrap();
    let full_path = builder.build().verify(&server, &[], &tls, time).unwrap();
    assert_path(&full_path, &root_id, &[&server, &intermediate, &root]);

    let presented = [intermediate, root];
    for store in [
        TrustStore::builder().build(),
        single_anchor(&cert!("root-alternate")).0,
    ] {
        assert_eq!(
            store
                .verify(&server, &presented, &partial, time)
                .unwrap_err()
                .kind(),
            Failure::Untrusted
        );
    }
    let (leaf_only, _) = single_anchor(&server);
    let error = leaf_only.verify(&server, &[], &partial, time).unwrap_err();
    assert_eq!(error.kind(), Failure::Untrusted);
}

#[test]
fn expired_trust_anchor_is_rejected_at_its_not_after() {
    let not_after = at(1_735_689_600); // 2025-01-01 00:00:00 UTC
    let server = cert!("server");
    let intermediate = cert!("intermediate");
    let expired = cert!("root-expired");
    let (store, id) = single_anchor(&expired);
    let tls = policy(SERVER);
    let before_expiry = not_after - Duration::from_secs(1);

    let path = store
        .verify(&server, from_ref(&intermediate), &tls, before_expiry)
        .unwrap();
    assert_path(&path, &id, &[&server, &intermediate, &expired]);
    for policy in [tls, tls.with_partial_chain()] {
        assert_failure(
            store.verify(&server, from_ref(&intermediate), &policy, not_after),
            Failure::Expired,
            2,
        );
    }
    single_anchor(&cert!("root"))
        .0
        .verify(&server, from_ref(&intermediate), &tls, not_after)
        .unwrap();
}

#[test]
fn anchor_name_constraints_apply_even_with_a_matching_san() {
    let constrained = cert!("root-name-constrained");
    let (store, id) = single_anchor(&constrained);
    let intermediate = cert!("intermediate");
    let allowed = cert!("server-allowed");
    let path = store
        .verify(
            &allowed,
            from_ref(&intermediate),
            &policy(Purpose::TlsServerDns("server.allowed.example.test")),
            check_time(),
        )
        .unwrap();
    assert_path(&path, &id, &[&allowed, &intermediate, &constrained]);
    assert_failure(
        store.verify(
            &cert!("server"),
            from_ref(&intermediate),
            &policy(SERVER),
            check_time(),
        ),
        Failure::NameConstraintViolation,
        0,
    );
}

#[test]
fn trust_anchor_must_be_a_ca_and_obey_path_length_and_critical_extensions() {
    let server = cert!("server");
    let intermediate = cert!("intermediate");
    let tls = policy(SERVER);
    let time = check_time();
    for (anchor, failure) in [
        (cert!("root-not-ca"), Failure::InvalidCa),
        (cert!("root-pathlen-zero"), Failure::PathLengthExceeded),
        (cert!("root-critical-policy"), Failure::CriticalExtension),
    ] {
        assert_failure(
            single_anchor(&anchor)
                .0
                .verify(&server, from_ref(&intermediate), &tls, time),
            failure,
            2,
        );
    }

    let anchor = cert!("root-pathlen-zero");
    let direct = cert!("server-direct");
    let (store, id) = single_anchor(&anchor);
    let path = store.verify(&direct, &[], &tls, time).unwrap();
    assert_path(&path, &id, &[&direct, &anchor]);
}

#[test]
fn rejects_unknown_critical_extensions_at_each_depth() {
    let leaf = cert!("server");
    let intermediate = cert!("intermediate");
    let root = cert!("root");
    let bad_leaf = cert!("server-unknown-critical");
    let bad_intermediate = cert!("intermediate-unknown-critical");
    let bad_root = cert!("root-unknown-critical");
    let (store, id) = single_anchor(&root);
    let (bad_root_store, _) = single_anchor(&bad_root);
    let time = check_time();

    for cert in [&bad_leaf, &bad_intermediate, &bad_root] {
        assert!(cert.extensions().unwrap().iter().any(|extension| {
            extension.critical
                && extension.oid.to_dotted_decimal().unwrap() == "1.3.6.1.4.1.32473.2"
        }));
    }
    for purpose in [SERVER, Purpose::PathOnly] {
        let policy = policy(purpose);
        let path = store
            .verify(&leaf, from_ref(&intermediate), &policy, time)
            .unwrap();
        assert_path(&path, &id, &[&leaf, &intermediate, &root]);
        for (store, leaf, issuer, depth) in [
            (&store, &bad_leaf, &intermediate, 0),
            (&store, &leaf, &bad_intermediate, 1),
            (&bad_root_store, &leaf, &intermediate, 2),
        ] {
            assert_failure(
                store.verify(leaf, from_ref(issuer), &policy, time),
                Failure::CriticalExtension,
                depth,
            );
        }
    }
}

#[test]
fn rejects_weak_rsa_keys_at_every_depth_and_sha1_signatures_below_the_anchor() {
    let server = cert!("server");
    let intermediate = cert!("intermediate");
    let root = cert!("root");
    let tls = policy(SERVER);
    let time = check_time();
    let (store, _) = single_anchor(&root);

    for leaf in [cert!("server-weak-key"), cert!("server-sha1")] {
        assert_failure(
            store.verify(&leaf, from_ref(&intermediate), &tls, time),
            Failure::UnsupportedAlgorithm,
            0,
        );
    }
    assert_failure(
        store.verify(
            &cert!("server-via-weak-key"),
            &[cert!("intermediate-weak-key")],
            &tls,
            time,
        ),
        Failure::UnsupportedAlgorithm,
        1,
    );
    assert_failure(
        store.verify(&server, &[cert!("intermediate-sha1")], &tls, time),
        Failure::UnsupportedAlgorithm,
        1,
    );
    assert_failure(
        single_anchor(&cert!("root-weak-key")).0.verify(
            &server,
            &[cert!("intermediate-via-weak-root")],
            &tls,
            time,
        ),
        Failure::UnsupportedAlgorithm,
        2,
    );
}

#[test]
fn trust_anchor_signature_algorithm_is_not_restricted() {
    let server = cert!("server");
    let intermediate = cert!("intermediate");
    // The primary root's subject and key, self-signed with SHA-1.
    let anchor = cert!("root-sha1");
    let (store, id) = single_anchor(&anchor);
    let tls = policy(SERVER);

    // The default policy verifies the SHA-1 self-signature; a partial chain does not.
    for policy in [tls, tls.with_partial_chain()] {
        let path = store
            .verify(&server, from_ref(&intermediate), &policy, check_time())
            .unwrap();
        assert_path(&path, &id, &[&server, &intermediate, &anchor]);
    }
}

#[test]
fn registration_rejects_anchors_that_verification_cannot_process() {
    let root = cert!("root");
    let client = cert!("client");
    let intermediate = cert!("intermediate");
    let unsupported = cert!("root-email-constrained");
    let tls_client = policy(Purpose::TlsClient);
    let mut builder = TrustStore::builder();
    let id = builder.add_anchor(&root).unwrap();
    for (anchor, kind) in [
        (
            &cert!("root-malformed-constraints"),
            ErrorKind::MalformedInput,
        ),
        (&unsupported, ErrorKind::InvalidParameter),
        (&cert!("root-pathlen-large"), ErrorKind::LimitExceeded),
    ] {
        assert_eq!(builder.add_anchor(anchor).unwrap_err().kind(), kind);
    }

    // A rejected registration leaves the builder and its snapshot usable.
    let store = builder.build();
    let path = store
        .verify(&client, from_ref(&intermediate), &tls_client, check_time())
        .unwrap();
    assert_path(&path, &id, &[&client, &intermediate, &root]);

    // Verification applies the same checks to issuer candidates it never selects.
    let candidates = [intermediate, unsupported];
    let error = store
        .verify(&client, &candidates, &tls_client, check_time())
        .unwrap_err();
    assert_eq!(
        (error.kind(), error.depth()),
        (Failure::NameConstraintViolation, None)
    );
}

#[test]
fn rejects_unsupported_public_key_parameters_and_signature_algorithms() {
    let (store, _) = single_anchor(&cert!("root"));
    let intermediates = [cert!("intermediate")];
    let tls = policy(SERVER);
    let time = check_time();
    store
        .verify(&cert!("server-ec-named"), &intermediates, &tls, time)
        .unwrap();
    for leaf in [
        cert!("server-ec-explicit"),
        cert!("server-rsa-e3"),
        cert!("server-pss"),
    ] {
        assert_failure(
            store.verify(&leaf, &intermediates, &tls, time),
            Failure::UnsupportedAlgorithm,
            0,
        );
    }
}

#[test]
fn verifies_a_chain_with_ecdsa_certificate_signatures() {
    let root = cert!("root-ecdsa");
    let server = cert!("server-ecdsa");
    let candidates = [cert!("intermediate"), cert!("intermediate-ecdsa")];
    let mut builder = TrustStore::builder();
    builder.add_anchor(cert!("root")).unwrap();
    let id = builder.add_anchor(&root).unwrap();
    let path = builder
        .build()
        .verify(&server, &candidates, &policy(SERVER), check_time())
        .unwrap();
    assert_path(&path, &id, &[&server, &candidates[1], &root]);
}

#[test]
fn full_chain_checks_the_leaf_signature_and_the_anchors_self_signature() {
    fn corrupt_signature(cert: &Certificate) -> Certificate {
        let mut der = cert.as_der().to_vec();
        *der.last_mut().unwrap() ^= 1;
        Certificate::from_der(&der).unwrap()
    }
    let server = cert!("server");
    let intermediate = cert!("intermediate");
    let intermediates = from_ref(&intermediate);
    let root = cert!("root");
    let time = check_time();
    let (trusted, id) = single_anchor(&root);
    let bad_root = corrupt_signature(&root);
    let (bad_self_signature, bad_root_id) = single_anchor(&bad_root);
    let bad_leaf = corrupt_signature(&server);

    for purpose in [SERVER, Purpose::PathOnly] {
        let policy = policy(purpose);
        let path = trusted
            .verify(&server, intermediates, &policy, time)
            .unwrap();
        assert_path(&path, &id, &[&server, &intermediate, &root]);
        assert_failure(
            trusted.verify(&bad_leaf, intermediates, &policy, time),
            Failure::InvalidSignature,
            0,
        );
        assert_failure(
            bad_self_signature.verify(&server, intermediates, &policy, time),
            Failure::InvalidSignature,
            2,
        );

        let partial = policy.with_partial_chain();
        let path = bad_self_signature
            .verify(&server, intermediates, &partial, time)
            .unwrap();
        assert_path(&path, &bad_root_id, &[&server, &intermediate, &bad_root]);
        assert_failure(
            bad_self_signature.verify(&bad_leaf, intermediates, &partial, time),
            Failure::InvalidSignature,
            0,
        );
    }
}

#[test]
fn verifies_cross_signed_paths_and_returns_only_the_selected_certificates() {
    let server = cert!("server");
    let primary = cert!("intermediate");
    let cross_signed = cert!("intermediate-cross");
    let root = cert!("root");
    let alternate = cert!("root-alternate");
    let tls = policy(SERVER);
    let time = check_time();
    assert_eq!(
        primary.subject().unwrap().as_der(),
        cross_signed.subject().unwrap().as_der()
    );
    assert_eq!(
        primary.public_key_der().unwrap().as_ref(),
        cross_signed.public_key_der().unwrap().as_ref()
    );

    for (anchor, selected, unused) in [
        (&root, &primary, &alternate),
        (&alternate, &cross_signed, &root),
    ] {
        let (store, id) = single_anchor(anchor);
        let candidates = [unused.clone(), selected.clone()];
        let path = store.verify(&server, &candidates, &tls, time).unwrap();
        assert_path(&path, &id, &[&server, selected, anchor]);
    }
}

#[test]
fn rejects_a_selected_cross_signed_path_that_fails_algorithm_policy() {
    let server = cert!("server");
    let weak = cert!("intermediate-sha1");
    let strong = cert!("intermediate-cross");
    let alternate = cert!("root-alternate");
    let mut builder = TrustStore::builder();
    builder.add_anchor(cert!("root")).unwrap();
    let alternate_id = builder.add_anchor(&alternate).unwrap();
    let store = builder.build();
    let tls = policy(SERVER);
    let time = check_time();

    // Both issuer certificates match. Native selects the first; the policy
    // rejects a weak selected path without restarting the native search.
    let weak_first = [weak.clone(), strong.clone()];
    assert_failure(
        store.verify(&server, &weak_first, &tls, time),
        Failure::UnsupportedAlgorithm,
        1,
    );
    let strong_first = [strong.clone(), weak];
    let path = store.verify(&server, &strong_first, &tls, time).unwrap();
    assert_path(&path, &alternate_id, &[&server, &strong, &alternate]);
}

#[test]
fn checks_system_time_boundaries_without_losing_the_supplied_instant() {
    let not_before = at(1_640_995_200); // 2022-01-01 00:00:00 UTC
    let after_2038 = UNIX_EPOCH.checked_add(Duration::from_secs(2_177_452_800));
    let not_after = UNIX_EPOCH.checked_add(Duration::from_secs(LEAF_NOT_AFTER));
    let tick = Duration::from_millis(1);
    let server = cert!("server");
    let intermediates = [cert!("intermediate")];
    let (store, _) = single_anchor(&cert!("root"));
    let tls = policy(SERVER);

    for time in [Some(not_before), after_2038, not_after.map(|t| t - tick)]
        .into_iter()
        .flatten()
    {
        let path = store.verify(&server, &intermediates, &tls, time).unwrap();
        assert_eq!(path.verification_time(), time);
    }
    assert_failure(
        store.verify(&server, &intermediates, &tls, not_before - tick),
        Failure::NotYetValid,
        0,
    );
    if let Some(time) = not_after {
        assert_failure(
            store.verify(&server, &intermediates, &tls, time),
            Failure::Expired,
            0,
        );
    }
    assert_eq!(
        store
            .verify(&server, &intermediates, &tls, UNIX_EPOCH - tick)
            .unwrap_err()
            .kind(),
        Failure::NotYetValid,
    );

    // Not all SystemTime implementations can represent these instants.
    if let Some(time) = UNIX_EPOCH.checked_add(Duration::from_secs(253_402_300_800)) {
        let error = store
            .verify(&server, &intermediates, &tls, time)
            .unwrap_err();
        assert_eq!(
            (error.kind(), error.depth()),
            (Failure::InvalidParameter, None)
        );
    }
    let before_supported_range = UNIX_EPOCH.checked_sub(Duration::from_secs(62_167_219_200) + tick);
    if let Some(time) = before_supported_range {
        let error = store
            .verify(&server, &intermediates, &tls, time)
            .unwrap_err();
        assert_eq!(
            (error.kind(), error.depth()),
            (Failure::InvalidParameter, None)
        );
    }
}

#[test]
fn limits_intermediates_in_selected_path_and_in_the_candidate_list() {
    let direct = cert!("server-direct");
    let server = cert!("server");
    let intermediate = cert!("intermediate");
    let (store, _) = single_anchor(&cert!("root"));
    let tls = policy(SERVER);
    let time = check_time();
    let no_intermediates = tls.with_max_intermediates(0).unwrap();

    store
        .verify(&direct, from_ref(&intermediate), &no_intermediates, time)
        .unwrap();
    let error = store
        .verify(&server, from_ref(&intermediate), &no_intermediates, time)
        .unwrap_err();
    assert_eq!(error.kind(), Failure::PathLengthExceeded);
    store
        .verify(&server, &vec![intermediate.clone(); 32], &tls, time)
        .unwrap();
    let error = store
        .verify(&server, &vec![intermediate; 33], &tls, time)
        .unwrap_err();
    assert_eq!(
        (error.kind(), error.depth()),
        (Failure::LimitExceeded, None)
    );
}

#[test]
#[cfg(not(target_arch = "wasm32"))]
fn concurrent_verification_does_not_share_time_identity_or_purpose() {
    use std::sync::Barrier;
    use std::thread;
    let root = cert!("root");
    let server = cert!("server");
    let client = cert!("client");
    let intermediate = cert!("intermediate");
    let (store, id) = single_anchor(&root);
    let time = check_time();
    let tls_server = policy(SERVER);
    let tls_client = policy(Purpose::TlsClient);
    let cases = [
        (&server, tls_server, time, None),
        (&client, tls_client, time, None),
        (
            &server,
            policy(Purpose::TlsServerIp("192.0.2.11".parse().unwrap())),
            time,
            Some(Failure::NameMismatch),
        ),
        (
            &server,
            tls_server,
            at(1_640_995_199), // one second before the leaf's notBefore
            Some(Failure::NotYetValid),
        ),
        (&server, tls_client, time, Some(Failure::InvalidPurpose)),
    ];
    let ready = Barrier::new(cases.len());
    thread::scope(|scope| {
        for (leaf, policy, time, failure) in cases {
            let store = store.clone();
            let (ready, id, root, intermediate) = (&ready, &id, &root, &intermediate);
            scope.spawn(move || {
                ready.wait();
                for _ in 0..16 {
                    let result = store.verify(leaf, from_ref(intermediate), &policy, time);
                    if let Some(kind) = failure {
                        assert_failure(result, kind, 0);
                    } else {
                        let path = result.unwrap();
                        assert_eq!(path.verification_time(), time);
                        assert_path(&path, id, &[leaf, intermediate, root]);
                    }
                }
            });
        }
    });
}
