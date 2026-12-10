# Formal verification of *aws-lc-rs*

*aws-lc-rs* uses [Kani](https://model-checking.github.io/kani/) to prove properties of its Rust code. Kani checks a proof harness for every value of its inputs, not for sampled ones. Along with the assertions the harness states, it checks that no execution panics, overflows, or accesses memory out of bounds.

The harnesses are `#[kani::proof]` functions in `#[cfg(kani)] mod verification` blocks beside the code they cover. A normal build does not compile them, and Kani adds no dependency to the crate.

The padding proofs check the shared Rust helper at both the AES (16-byte) and DES/3DES (8-byte) block sizes without running either cipher. The AES key-wrap proof checks the Rust wrapper's buffer bounds and returned length; it treats the key schedule as opaque and does not verify its initialization or the ciphertext.

## What the proofs do not cover

* **AWS-LC.** Kani analyzes Rust only. A harness that reaches an *AWS-LC* function replaces it with a model from [`kani_stubs.rs`](aws-lc-rs/src/kani_stubs.rs), so the proof holds only as far as that model matches the C function. *AWS-LC* has its own [formal verification](https://github.com/awslabs/aws-lc-verification).
* **Inputs beyond a harness's bounds.** A harness over variable-length data fixes a maximum length and says why that length suffices.
* **Concurrency and timing.** Kani checks single-threaded executions and has no model of time.

## Running the proofs

Install the Kani release pinned as `KANI_VERSION` in [`analysis.yml`](.github/workflows/analysis.yml), then run every harness:

```sh
cargo install --locked kani-verifier --version <KANI_VERSION>
cargo kani setup
make -C aws-lc-rs kani
```

To run a subset, pass a filter to the script: `scripts/ci/run_kani.sh --harness counter32`.

## Adding a proof

1. Put the harness in a `#[cfg(kani)] mod verification` block in the file that defines the code.
2. Take inputs from `kani::any()`. State each restriction with `kani::assume`, and say in a comment why callers meet it.
3. Give a harness that loops over a symbolic length a `#[kani::unwind(n)]` bound. Kani fails the harness if `n` is too small.
4. If the code calls *AWS-LC*, annotate the harness with `#[kani::use_stub_set(crate::kani_stubs::aws_lc)]`, and add a model for any function `kani_stubs.rs` lacks. Give each buffer that reaches *AWS-LC* its own allocation of exactly its length, such as `vec![0u8; len]`. Kani checks bounds per allocation, so a slice of a larger array hides an overrun that stays inside the array.
5. Confirm the proof can fail: break the code under test and check that Kani reports it. A proof earns its place when it catches a break that the existing tests miss.
