# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0 OR ISC

# /// script
# requires-python = ">=3.9"
# dependencies = ["pycryptodome==3.23.0"]
# ///

"""Regenerate public test certificates with OpenSSL 3.5+; never use these keys elsewhere."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from Crypto.Hash import SHA256, SHAKE256
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import DSS, pss
from Crypto.Util.asn1 import DerBitString, DerSequence

CA_FROM = "20200101000000Z"
CA_TO = "20450101000000Z"
LEAF_FROM = "20220101000000Z"
LEAF_TO = "20420101000000Z"
SERVER_DNS = "server.example.test"
ROOT_DN = "/CN=Verification Root"
INTERMEDIATE_DN = "/CN=Verification Intermediate"
SERVER_DN = "/CN=wrong-cn.example.test"
SERVER_SAN = f"DNS:{SERVER_DNS},DNS:*.wild.example.test,IP:192.0.2.10,IP:2001:db8::10"
UNKNOWN_CRITICAL = "1.3.6.1.4.1.32473.2 = critical,DER:05:00\n"


def fixture_rng(label):
    # Reproducible and intentionally public seed material. Not a production RNG.
    return SHAKE256.new(f"aws-lc-rs x509 verification fixtures v1: {label}".encode()).read


def fixture_p256_key(name):
    # A 31-byte value plus one is nonzero and below the P-256 group order.
    scalar = 1 + int.from_bytes(fixture_rng(f"key:{name}")(31), "big")
    return ECC.construct(curve="P-256", d=scalar)


class Generator:
    def __init__(self, work, openssl):
        self.work = work
        self.openssl = openssl
        self.keys = {}
        self.certificates = {}

    def run_openssl(self, *args):
        return subprocess.check_output(
            [self.openssl, *args], env={**os.environ, "OPENSSL_CONF": os.devnull},
        )

    def key(self, name, bits=2048, exponent=65537):
        key = RSA.generate(bits, randfunc=fixture_rng(f"key:{name}"), e=exponent)
        self.keys[name] = key
        (self.work / f"{name}.key").write_bytes(key.export_key())
        (self.work / f"{name}.pub").write_bytes(key.public_key().export_key())

    def ec_signing_key(self, name):
        key = fixture_p256_key(name)
        self.keys[name] = key
        (self.work / f"{name}.key").write_text(key.export_key(format="PEM"), encoding="ascii")
        (self.work / f"{name}.pub").write_text(
            key.public_key().export_key(format="PEM"), encoding="ascii",
        )

    def ec_public_keys(self):
        key = fixture_p256_key("ec-p256").public_key()
        named = self.work / "ec-named.pub"
        named.write_bytes(key.export_key(format="PEM").encode("ascii"))
        (self.work / "ec-explicit.pub").write_bytes(self.run_openssl(
            "pkey", "-pubin", "-pubout", "-in", str(named), "-ec_param_enc", "explicit",
        ))

    def certificate(self, name, subject, key, extensions, start, end, *,
                    issuer=None, digest="sha256", rsa_pss=False):
        extfile = self.work / "extensions.cnf"
        extfile.write_text("subjectKeyIdentifier = hash\n" + extensions, encoding="ascii")
        cmd = [
            "x509", "-new", "-outform", "DER", "-subj", subject,
            "-force_pubkey", str(self.work / f"{key}.pub"),
            "-not_before", start, "-not_after", end,
            "-set_serial", str(len(self.certificates) + 1),
            "-extfile", str(extfile), f"-{digest}",
        ]
        signer = key if issuer is None else self.certificates[issuer][1]
        key_path = str(self.work / f"{signer}.key")
        if issuer is None:
            cmd.extend(["-key", key_path])
        else:
            cmd.extend(["-CA", str(self.certificates[issuer][0]), "-CAkey", key_path])
        if rsa_pss:
            cmd.extend([
                "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32",
                "-sigopt", "rsa_mgf1_md:sha256",
            ])
        der = self.run_openssl(*cmd)
        signer_key = self.keys[signer]
        if rsa_pss:
            deterministic_signer = pss.new(
                signer_key, salt_bytes=32, rand_func=fixture_rng(f"pss:{name}"),
            )
        elif isinstance(signer_key, ECC.EccKey):
            deterministic_signer = DSS.new(signer_key, "deterministic-rfc6979", encoding="der")
        else:
            deterministic_signer = None
        if deterministic_signer is not None:
            # Keep OpenSSL's TBSCertificate and AlgorithmIdentifier but replace
            # its randomized signature with a deterministic one using the same algorithm.
            assert digest == "sha256"
            cert = DerSequence().decode(der)
            signature = deterministic_signer.sign(SHA256.new(cert[0]))
            cert[2] = DerBitString(signature).encode()
            der = cert.encode()
        path = self.work / f"{name}.der"
        path.write_bytes(der)
        self.certificates[name] = (path, key)

    def ca(self, name, subject, key, *, issuer=None, pathlen=1, end=CA_TO,
           extra="", is_ca=True, digest="sha256"):
        constraints = f"TRUE,pathlen:{pathlen}" if is_ca else "FALSE"
        self.certificate(name, subject, key, (
            f"basicConstraints = critical,CA:{constraints}\n"
            "keyUsage = critical,keyCertSign,cRLSign\n"
            "authorityKeyIdentifier = keyid:always\n"
            + extra
        ), CA_FROM, end, issuer=issuer, digest=digest)

    def leaf(self, name, *, subject=SERVER_DN, key="leaf", issuer="intermediate",
             purpose="serverAuth", san=SERVER_SAN, usage="digitalSignature", extra="", **signature):
        self.certificate(name, subject, key, (
            "basicConstraints = critical,CA:FALSE\n"
            f"keyUsage = critical,{usage}\n"
            f"extendedKeyUsage = {purpose}\n"
            "authorityKeyIdentifier = keyid:always\n"
            + (f"subjectAltName = {san}\n" if san else "")
            + extra
        ), LEAF_FROM, LEAF_TO, issuer=issuer, **signature)

    def generate(self):
        for name in ("root", "other-root", "intermediate", "leaf"):
            self.key(name)
        self.key("rsa1024", bits=1024)
        self.key("rsa-e3", exponent=3)
        self.ec_public_keys()

        self.ca("root", ROOT_DN, "root")
        self.ca("root-reissued", ROOT_DN, "root")
        self.ca("root-lookalike", ROOT_DN, "other-root")
        self.ca("root-alternate", "/CN=Verification Alternate Root", "other-root")
        self.ca("root-expired", ROOT_DN, "root", end="20250101000000Z")
        self.ca("root-name-constrained", ROOT_DN, "root",
                extra="nameConstraints = critical,permitted;DNS:.allowed.example.test\n")
        self.ca("root-pathlen-zero", ROOT_DN, "root", pathlen=0)
        self.ca("root-not-ca", ROOT_DN, "root", is_ca=False)
        self.ca("root-weak-key", ROOT_DN, "rsa1024")
        self.ca("root-sha1", ROOT_DN, "root", digest="sha1")
        self.ca("root-critical-policy", ROOT_DN, "root",
                extra="certificatePolicies = critical,1.3.6.1.4.1.32473.1\n")

        self.ca("intermediate", INTERMEDIATE_DN, "intermediate", issuer="root", pathlen=0)
        self.ca("intermediate-cross", INTERMEDIATE_DN, "intermediate",
                issuer="root-alternate", pathlen=0)
        self.ca("intermediate-sha1", INTERMEDIATE_DN, "intermediate",
                issuer="root", pathlen=0, digest="sha1")
        self.ca("intermediate-weak-key", INTERMEDIATE_DN, "rsa1024", issuer="root", pathlen=0)
        self.ca("intermediate-via-weak-root", INTERMEDIATE_DN, "intermediate",
                issuer="root-weak-key", pathlen=0)

        self.leaf("server")
        self.leaf("server-no-cn", subject="/O=Verification Tests",
                  san=f"DNS:{SERVER_DNS},DNS:192.0.2.99,DNS:2001:db8::99")
        self.leaf("server-cn-only", subject=f"/CN={SERVER_DNS}", san=None)
        self.leaf("client", subject="/CN=Verification Client", purpose="clientAuth", san=None)
        self.leaf("server-allowed", san="DNS:server.allowed.example.test")
        self.leaf("server-direct", issuer="root")
        self.leaf("server-weak-key", key="rsa1024")
        self.leaf("server-via-weak-key", issuer="intermediate-weak-key")
        self.leaf("server-rsa-e3", key="rsa-e3")
        self.leaf("server-sha1", digest="sha1")
        self.leaf("server-pss", rsa_pss=True)
        self.leaf("server-ec-named", key="ec-named")
        self.leaf("server-ec-explicit", key="ec-explicit")

        self.leaf("server-unknown-critical", extra=UNKNOWN_CRITICAL)
        self.ca("intermediate-unknown-critical", INTERMEDIATE_DN, "intermediate",
                issuer="root", pathlen=0, extra=UNKNOWN_CRITICAL)
        self.ca("root-unknown-critical", ROOT_DN, "root", extra=UNKNOWN_CRITICAL)
        self.leaf("server-key-encipherment", usage="keyEncipherment")

        self.ec_signing_key("root-ecdsa")
        self.ec_signing_key("intermediate-ecdsa")
        self.ca("root-ecdsa", "/CN=Verification ECDSA Root", "root-ecdsa")
        self.ca("intermediate-ecdsa", "/CN=Verification ECDSA Intermediate", "intermediate-ecdsa",
                issuer="root-ecdsa", pathlen=0)
        self.leaf("server-ecdsa", key="ec-named", issuer="intermediate-ecdsa")

        # Unrelated roots that cannot be registered as trust anchors. Keep new
        # fixtures at the end: serial numbers follow the order of generation.
        self.ca("root-email-constrained", "/CN=Verification Email Constrained Root", "other-root",
                extra="nameConstraints = critical,permitted;email:.example.test\n")
        self.ca("root-pathlen-large", "/CN=Verification Large Path Length Root", "other-root",
                pathlen=256)
        self.certificate("root-malformed-constraints", "/CN=Verification Malformed Root",
                         "other-root", "basicConstraints = critical,DER:30:00:00\n",
                         CA_FROM, CA_TO)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="path to OpenSSL 3.5 or later")
    parser.add_argument("--check", action="store_true", help="compare without writing fixtures")
    args = parser.parse_args()
    output = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="x509-validation-") as temporary:
        g = Generator(Path(temporary), args.openssl)
        g.generate()
        if args.check:
            extras = sorted(path.name for path in output.glob("*.der")
                            if path.stem not in g.certificates)
            if extras:
                raise SystemExit(f"Unexpected fixtures: {', '.join(extras)}")
        for certificate, _ in g.certificates.values():
            der = certificate.read_bytes()
            dest = output / certificate.name
            if args.check:
                if not dest.is_file() or dest.read_bytes() != der:
                    raise SystemExit(f"Regenerated fixture differs: {dest.name}")
            else:
                dest.write_bytes(der)


if __name__ == "__main__":
    main()
