// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::{
    copy_writable, execute_command, is_small, target_arch, test_nasm_command, use_prebuilt_nasm,
};

/// SHA-256 digests of the shipped prebuilt NASM objects in
/// `builder/prebuilt-nasm/`. Verified before any object is copied into
/// the link, so a corrupted or tampered `.obj` in the crate tarball (or
/// checkout) fails the build instead of being linked blindly. When the
/// prebuilt objects are regenerated, recompute this table.
const PREBUILT_NASM_SHA256: &[(&str, &str)] = &[
    (
        "aes128gcmsiv-x86_64.obj",
        "ae9815603a945ddf340b46af68e5c36244ea8adfeb1a991f32029c12ef1223eb",
    ),
    (
        "aesni-gcm-avx512.obj",
        "fb67c79dce0799ab7f0aa79088a314215111862ec0d573a3372ac626c37ef9b3",
    ),
    (
        "aesni-gcm-x86_64.obj",
        "8fae261fb75dcda9ed66192e7e11134b5200a8c2da0a35a31290b25d22db8a6b",
    ),
    (
        "aesni-sha1-x86_64.obj",
        "fd3de7df32f82256ad25692bd6edbd1672691f7c1e59a10ca10f99cbf7bb95e7",
    ),
    (
        "aesni-sha256-x86_64.obj",
        "953119e31bd99ff4b47e6210e1ba84b98f5986380b2a5d9a410a9fcf610158b0",
    ),
    (
        "aesni-x86_64.obj",
        "8cb748e32e911be63132fbb0d3b179ebcee73036a2c47842d7cdab107603eefe",
    ),
    (
        "aesni-xts-avx512.obj",
        "70721670b350ece9b3e7ea1ea29dd37cbe5671cffc28815f880fb63dcc74e16f",
    ),
    (
        "chacha-x86_64.obj",
        "992cbc623cb80f347410038429e9919b702de4b15e71ef1c9a7f9482ade15c6d",
    ),
    (
        "chacha20_poly1305_x86_64.obj",
        "2638ee155395c36dbcbbebec4a1100ffe6c52d24315f31bd56d5668377eee03f",
    ),
    (
        "ghash-ssse3-x86_64.obj",
        "0e4e86efcb6e58e1f724b32c654c2225916cdba0982dc4c8f9126087300c9833",
    ),
    (
        "ghash-x86_64.obj",
        "0eddadd01d3f20cd57e6875fb6bfbe829dd19f384a297113f7f728ae21b97c94",
    ),
    (
        "md5-x86_64.obj",
        "c745f68222c8a23c8c69d27c6fabe66f075d2c8805f234c8e891e44e4a1e9c99",
    ),
    (
        "p256-x86_64-asm.obj",
        "bbccfe6b6d7d18c851d91336a66aa05962c6f3da98dba333555798520d2b7e45",
    ),
    (
        "p256_beeu-x86_64-asm.obj",
        "86675eb3f83bb216fd6cf19a0e69517351c3b32a83bbd7794144811a4bc27c74",
    ),
    (
        "rdrand-x86_64.obj",
        "c2d4aa931b11ff26a4dd76efdb83a3d3358ab58436ae1dcb4fd74d70f88cd435",
    ),
    (
        "rsaz-2k-avx512.obj",
        "96980a95625e6988844bbd87eaf9a6aae0b771d70b37d534df42c5dfac905e10",
    ),
    (
        "rsaz-3k-avx512.obj",
        "a8b009ca48fce09696102d6e36850900b5ba6f3331c431543534a92f7d272586",
    ),
    (
        "rsaz-4k-avx512.obj",
        "ca8fbcdf37ea19327bc6ebeb47c04f709f016f90145d600ba924eb4603e11ca1",
    ),
    (
        "rsaz-avx2.obj",
        "a515defc8e6a67ce8ddbf37368d8c355660b7088c7bdf3a12a16994af9482998",
    ),
    (
        "sha1-x86_64.obj",
        "9f107b3705011c102297f1c3aba7645d93b22dfb51d6fd826b4210094b8a38d0",
    ),
    (
        "sha256-x86_64.obj",
        "b5e3b79ae0d0727543c93e9287001465448323130a22abbbbb2d4b17e7bcf4fc",
    ),
    (
        "sha512-x86_64.obj",
        "99fcbd5fca6538a38fe546c3ca6fcc65f0e0ac105b5197a1e45fcdc41df6394a",
    ),
    (
        "trampoline-x86_64.obj",
        "afa68b15f2d5725850212fefc89cd022683feb7fd351c420450214bbff687977",
    ),
    (
        "vpaes-x86_64.obj",
        "72d6e40d6d84772fce8ddf924dcaf48ec22f76911a2273577192138878c3c74d",
    ),
    (
        "x86_64-mont.obj",
        "27954cace8138edf458835bd309d02473b42d7396901359682029fe1b39c1cd2",
    ),
    (
        "x86_64-mont5.obj",
        "86619187055e9b25b038deadc35c529f6d2a01f2c80c2c9d95e97b559e74b0c5",
    ),
];

/// Minimal self-contained SHA-256 (hex output) for verifying the
/// prebuilt objects above; the build script cannot depend on a crypto
/// crate to check its own inputs.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

/// Fails the build if the prebuilt object named `obj_name` in `dir` does
/// not match the embedded SHA-256 manifest (or is absent from it).
pub(crate) fn verify_prebuilt_nasm_object(dir: &Path, obj_name: &str) {
    let expected = PREBUILT_NASM_SHA256
        .iter()
        .find(|(name, _)| *name == obj_name)
        .map(|(_, digest)| *digest);
    let path = dir.join(obj_name);
    match expected {
        None => panic!(
            "Prebuilt NASM object {obj_name} is not in the SHA-256 manifest; \
             refusing to use an unverified object {}",
            path.display()
        ),
        Some(expected) => {
            let bytes = std::fs::read(&path).unwrap_or_else(|e| {
                panic!(
                    "Failed to read prebuilt NASM object {}: {e}",
                    path.display()
                )
            });
            let actual = sha256_hex(&bytes);
            assert_eq!(
                actual,
                expected,
                "Prebuilt NASM object {} SHA-256 mismatch (expected {expected}, got {actual}); \
                 refusing to link a corrupted or tampered object",
                path.display()
            );
        }
    }
}

#[derive(Debug)]
pub(crate) struct NasmBuilder {
    files: Vec<PathBuf>,
    includes: Vec<PathBuf>,
    defines: Vec<(String, Option<String>)>,
    flags: Vec<String>,
    out_dir: PathBuf,
    manifest_dir: PathBuf,
}

impl NasmBuilder {
    pub(crate) fn new(manifest_dir: PathBuf, out_dir: PathBuf) -> Self {
        Self {
            files: Vec::new(),
            includes: Vec::new(),
            defines: Vec::new(),
            flags: Vec::new(),
            out_dir,
            manifest_dir,
        }
    }

    pub(crate) fn file<P: AsRef<Path>>(&mut self, p: P) -> &mut Self {
        self.files.push(p.as_ref().to_path_buf());
        self
    }

    pub(crate) fn include<P: AsRef<Path>>(&mut self, dir: P) -> &mut Self {
        self.includes.push(dir.as_ref().to_path_buf());
        self
    }

    pub(crate) fn define(&mut self, key: &str, val: Option<&str>) -> &mut Self {
        self.defines
            .push((key.to_string(), val.map(std::string::ToString::to_string)));
        self
    }

    pub(crate) fn flag(&mut self, flag: &str) -> &mut Self {
        self.flags.push(flag.to_string());
        self
    }

    pub(crate) fn compile_intermediates(&self) -> Vec<PathBuf> {
        let mut objects = Vec::new();

        if self.files.is_empty() {
            return vec![];
        }

        if test_nasm_command() {
            for src in &self.files {
                let obj_name = src
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
                    .replace(".asm", ".obj");
                let obj_path = self.out_dir.join(obj_name);

                let format = match target_arch().as_str() {
                    "x86_64" => "win64",
                    _ => "win32",
                };

                let mut args: Vec<OsString> = vec![
                    "-f".into(),
                    format.into(),
                    "-o".into(),
                    obj_path.as_os_str().into(),
                ];

                for inc in &self.includes {
                    args.push("-I".into());
                    args.push(inc.as_os_str().into());
                }

                for (key, val) in &self.defines {
                    let def = if let Some(v) = val {
                        format!("-D{key}={v}")
                    } else {
                        format!("-D{key}")
                    };
                    args.push(def.into());
                }

                args.extend(self.flags.iter().map(std::convert::Into::into));

                args.push(src.as_os_str().into());

                let result = execute_command(
                    "nasm".as_ref(),
                    &args
                        .iter()
                        .map(std::ffi::OsString::as_os_str)
                        .collect::<Vec<_>>(),
                );
                assert!(
                    result.status,
                    "NASM failed for {}:\n-----\n{}\n-----\n{}\n-----\n",
                    src.display(),
                    result.stdout,
                    result.stderr
                );

                objects.push(obj_path);
            }
        } else if use_prebuilt_nasm() {
            // Prebuilt objects cannot reflect small-mode defines; the
            // cc builder already refuses this pairing, and the NASM
            // builder enforces it again here so no caller can bypass it.
            assert!(
                !is_small(),
                "OPENSSL_SMALL is enabled but prebuilt NASM objects cannot apply \
                 size-optimization definitions. Install NASM or disable small mode."
            );
            let prebuilt_dir = self.manifest_dir.join("builder").join("prebuilt-nasm");
            for src in &self.files {
                let obj_name = src
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
                    .replace(".asm", ".obj");
                let obj_path = self.out_dir.join(&obj_name);
                let base_name = obj_name.strip_suffix(".obj").unwrap_or(&obj_name);
                let prebuilt_name = format!("{base_name}.obj");
                let prebuilt_src = prebuilt_dir.join(&prebuilt_name);
                if prebuilt_src.exists() {
                    verify_prebuilt_nasm_object(&prebuilt_dir, &prebuilt_name);
                    copy_writable(&prebuilt_src, &obj_path)
                        .expect("Failed to copy prebuilt NASM object");
                } else {
                    panic!("Prebuilt NASM object not found: {}", prebuilt_src.display());
                }
                objects.push(obj_path);
            }
        } else {
            panic!("NASM command not found! Build cannot continue.");
        }

        objects
    }
}

/// Verifies every object in the embedded manifest against `dir`.
/// Used by the CMake prebuilt-NASM path, whose copy is performed by a
/// shell/batch script outside this module's control.
pub(crate) fn verify_all_prebuilt_nasm_objects(dir: &Path) {
    for (name, _) in PREBUILT_NASM_SHA256 {
        verify_prebuilt_nasm_object(dir, name);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        sha256_hex, verify_all_prebuilt_nasm_objects, verify_prebuilt_nasm_object,
        PREBUILT_NASM_SHA256,
    };

    #[test]
    #[should_panic(expected = "SHA-256 mismatch")]
    fn tampered_prebuilt_object_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("aesni-x86_64.obj"), b"tampered").unwrap();
        verify_prebuilt_nasm_object(dir.path(), "aesni-x86_64.obj");
    }

    #[test]
    #[should_panic(expected = "not in the SHA-256 manifest")]
    fn unlisted_prebuilt_object_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("evil.obj"), b"").unwrap();
        verify_prebuilt_nasm_object(dir.path(), "evil.obj");
    }

    #[test]
    fn shipped_prebuilt_objects_match_manifest() {
        // Locate builder/prebuilt-nasm/ under either the upstream
        // workspace layout (CARGO_MANIFEST_DIR = <repo>/builder-test)
        // or this crate's own root; skip when neither is present (e.g.
        // the crate is built from a partial checkout in packaging CI).
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let candidates = [
            manifest.join("../aws-lc-sys/builder/prebuilt-nasm"),
            manifest.join("builder/prebuilt-nasm"),
            std::path::PathBuf::from("builder/prebuilt-nasm"),
        ];
        let Some(dir) = candidates.into_iter().find(|p| p.is_dir()) else {
            eprintln!("skipping: prebuilt-nasm directory not found");
            return;
        };
        assert_eq!(PREBUILT_NASM_SHA256.len(), 26);
        verify_all_prebuilt_nasm_objects(&dir);
    }

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Multi-block and padding-boundary inputs.
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}
