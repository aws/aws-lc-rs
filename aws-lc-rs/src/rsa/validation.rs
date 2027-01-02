// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Validation of RSA private key components against the criteria of FIPS 186-5, Appendix A.1.1.

use super::key::KeyPairComponents;
use crate::aws_lc::{
    BN_CTX_new, BN_cmp, BN_div, BN_gcd, BN_is_odd, BN_is_one, BN_mul, BN_new, BN_num_bits,
    BN_primality_test, BN_prime_checks_for_validation, BN_set_bit, BN_sqr, BN_sub, BN_ucmp,
    BN_value_one, RSA_check_key, RSA_get0_d, RSA_get0_dmp1, RSA_get0_dmq1, RSA_get0_e,
    RSA_get0_iqmp, RSA_get0_n, RSA_get0_p, RSA_get0_q, BIGNUM, BN_CTX, RSA,
};
use crate::error::KeyRejected;
use crate::ptr::{ConstPointer, LcPtr};
use core::cmp::Ordering;
use core::ffi::{c_int, c_uint};
use core::fmt::{self, Display, Formatter};
use core::ptr::null_mut;
use std::error::Error;

/// The reason that [`KeyPairComponents::validate`] rejected the components of an RSA key pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyPairComponentsError {
    /// `n` or `e` is empty or has a leading zero byte.
    InvalidEncoding,

    /// The length of `n` is odd, or is not between 2048 and 8192 bits.
    ModulusSize,

    /// `e` is even.
    PublicExponentEven,

    /// `e` is not greater than 2^16, or is longer than 33 bits.
    PublicExponentRange,

    /// `p` is not between √2 · 2^(nlen/2 - 1) and 2^(nlen/2) - 1, where nlen is the length of `n`
    /// in bits.
    PSize,

    /// `q` is not between √2 · 2^(nlen/2 - 1) and 2^(nlen/2) - 1, where nlen is the length of `n`
    /// in bits.
    QSize,

    /// |`p` - `q`| is not greater than 2^(nlen/2 - 100), where nlen is the length of `n` in bits.
    PrimesTooClose,

    /// `n` is not the product of `p` and `q`.
    ModulusMismatch,

    /// `e` and `p - 1` have a common factor.
    PNotCoprime,

    /// `e` and `q - 1` have a common factor.
    QNotCoprime,

    /// `d` is not greater than 2^(nlen/2), where nlen is the length of `n` in bits, or is not less
    /// than the least common multiple of `p - 1` and `q - 1`.
    PrivateExponentRange,

    /// `d` is not the inverse of `e` modulo the least common multiple of `p - 1` and `q - 1`.
    PrivateExponentMismatch,

    /// `dP` is not `d mod (p - 1)`.
    DPMismatch,

    /// `dQ` is not `d mod (q - 1)`.
    DQMismatch,

    /// `qInv` is not `q**-1 mod p`.
    QInvMismatch,

    /// `p` is not prime.
    PNotPrime,

    /// `q` is not prime.
    QNotPrime,

    /// The validation could not be completed, for example because an allocation failed.
    Unspecified,
}

impl Display for KeyPairComponentsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidEncoding => "n or e is empty or has a leading zero byte",
            Self::ModulusSize => "the length of n is not supported",
            Self::PublicExponentEven => "e is even",
            Self::PublicExponentRange => "e is out of range",
            Self::PSize => "p is out of range",
            Self::QSize => "q is out of range",
            Self::PrimesTooClose => "p and q are too close",
            Self::ModulusMismatch => "n is not the product of p and q",
            Self::PNotCoprime => "e and p - 1 have a common factor",
            Self::QNotCoprime => "e and q - 1 have a common factor",
            Self::PrivateExponentRange => "d is out of range",
            Self::PrivateExponentMismatch => "d is not the inverse of e",
            Self::DPMismatch => "dP is not consistent with d and p",
            Self::DQMismatch => "dQ is not consistent with d and q",
            Self::QInvMismatch => "qInv is not the inverse of q",
            Self::PNotPrime => "p is not prime",
            Self::QNotPrime => "q is not prime",
            Self::Unspecified => "the validation could not be completed",
        })
    }
}

impl Error for KeyPairComponentsError {}

impl From<()> for KeyPairComponentsError {
    fn from((): ()) -> Self {
        Self::Unspecified
    }
}

impl<Public, Private> KeyPairComponents<Public, Private>
where
    Public: AsRef<[u8]>,
    Private: AsRef<[u8]>,
{
    /// Validates these components against the criteria for RSA key pairs of
    /// [FIPS 186-5], Appendix A.1.1, and reports which check failed.
    ///
    /// This is stricter than [`KeyPair::from_components`](super::KeyPair::from_components), which
    /// accepts any components that pass this validation. In addition to the consistency of the
    /// components, it checks:
    /// * that `p` and `q` are prime, with a probability of error of at most 2^-128.
    /// * that `p` and `q` have the expected size and are not too close to each other.
    /// * that `e` is greater than 2^16.
    /// * that `d` is greater than 2^(nlen/2), where nlen is the length of `n` in bits, and less
    ///   than the least common multiple of `p - 1` and `q - 1`. Some implementations calculate
    ///   `d` modulo `(p - 1) * (q - 1)` instead. Those keys work, but most of them do not meet
    ///   this criterion.
    ///
    /// FIPS 186-5 allows values of `e` of up to 256 bits. Like the rest of this crate, this
    /// function only accepts up to 33 bits.
    ///
    /// The criteria on how a key pair is generated, such as the use of random primes, can't be
    /// checked.
    ///
    /// The primality tests make this function much slower than `from_components`. It is intended
    /// to be called once, when a key is imported.
    ///
    /// ```
    /// # fn import(
    /// #     components: &aws_lc_rs::rsa::KeyPairComponents<Vec<u8>>,
    /// # ) -> Result<(), Box<dyn std::error::Error>> {
    /// use aws_lc_rs::rsa::KeyPair;
    ///
    /// components.validate()?;
    /// let key_pair = KeyPair::from_components(components)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    /// The first check that failed.
    ///
    /// [FIPS 186-5]: https://doi.org/10.6028/NIST.FIPS.186-5
    pub fn validate(&self) -> Result<(), KeyPairComponentsError> {
        let rsa = self.build_rsa().map_err(|e| {
            if e == KeyRejected::invalid_encoding() {
                KeyPairComponentsError::InvalidEncoding
            } else {
                KeyPairComponentsError::Unspecified
            }
        })?;
        Validator::new(rsa)?.validate()
    }
}

/// Borrows a component from an `LcPtr<RSA>`.
macro_rules! component {
    ($rsa:expr, $get0:ident) => {
        $rsa.project_const_lifetime(unsafe { |rsa| $get0(rsa.as_const_ptr()) })
    };
}

/// The values used by more than one check.
///
/// Freeing a `BIGNUM`, an `RSA` or a `BN_CTX` zeroizes its memory. See `crate::ptr`.
struct Validator {
    rsa: LcPtr<RSA>,
    ctx: LcPtr<BN_CTX>,
    p_minus_1: LcPtr<BIGNUM>,
    q_minus_1: LcPtr<BIGNUM>,
}

impl Validator {
    fn new(rsa: LcPtr<RSA>) -> Result<Self, ()> {
        let ctx = LcPtr::new(unsafe { BN_CTX_new() })?;
        let one = one()?;
        let p_minus_1 = subtract(&component!(rsa, RSA_get0_p)?, &one)?;
        let q_minus_1 = subtract(&component!(rsa, RSA_get0_q)?, &one)?;
        Ok(Self {
            rsa,
            ctx,
            p_minus_1,
            q_minus_1,
        })
    }

    fn validate(mut self) -> Result<(), KeyPairComponentsError> {
        // The sizes are checked first, which bounds the cost of the checks that follow.
        let prime_bits = self.check_public_key()?;
        self.check_prime_sizes(prime_bits)?;
        self.check_modulus()?;
        self.check_coprime()?;
        self.check_private_exponent_range(prime_bits)?;

        // `BN_div` is not constant-time, unlike the arithmetic in `RSA_check_key`. It is only used
        // to find out what is wrong with a key that was already rejected.
        if 1 != unsafe { RSA_check_key(self.rsa.as_const_ptr()) } {
            return Err(self.find_inconsistency()?);
        }

        // By far the slowest check.
        self.check_primality()
    }

    /// Returns half of the length of `n` in bits, which is the expected length of `p` and `q`.
    fn check_public_key(&self) -> Result<c_uint, KeyPairComponentsError> {
        let n = component!(self.rsa, RSA_get0_n)?;
        let e = component!(self.rsa, RSA_get0_e)?;

        let n_bits = num_bits(&n);
        if !(2048..=8192).contains(&n_bits) || n_bits % 2 != 0 {
            return Err(KeyPairComponentsError::ModulusSize);
        }

        if 1 != unsafe { BN_is_odd(e.as_const_ptr()) } {
            return Err(KeyPairComponentsError::PublicExponentEven);
        }
        // An odd number is greater than 2^16 if it has at least 17 bits. `RSA_check_key` rejects
        // more than 33 bits.
        if !(17..=33).contains(&num_bits(&e)) {
            return Err(KeyPairComponentsError::PublicExponentRange);
        }

        Ok(n_bits / 2)
    }

    fn check_prime_sizes(&mut self, prime_bits: c_uint) -> Result<(), KeyPairComponentsError> {
        let p = component!(self.rsa, RSA_get0_p)?;
        let q = component!(self.rsa, RSA_get0_q)?;

        for (prime, error) in [
            (&p, KeyPairComponentsError::PSize),
            (&q, KeyPairComponentsError::QSize),
        ] {
            // prime >= sqrt(2) * 2^(prime_bits - 1) if prime^2 >= 2^(2 * prime_bits - 1).
            if num_bits(prime) != prime_bits
                || num_bits(&square(prime, &mut self.ctx)?.as_const()) != 2 * prime_bits
            {
                return Err(error);
            }
        }

        // The difference can be negative. `BN_ucmp` compares the absolute values.
        let difference = subtract(&p, &q)?;
        let bound = power_of_2(prime_bits - 100)?;
        if unsafe { BN_ucmp(difference.as_const_ptr(), bound.as_const_ptr()) } <= 0 {
            return Err(KeyPairComponentsError::PrimesTooClose);
        }

        Ok(())
    }

    fn check_modulus(&mut self) -> Result<(), KeyPairComponentsError> {
        let n = component!(self.rsa, RSA_get0_n)?;
        let p = component!(self.rsa, RSA_get0_p)?;
        let q = component!(self.rsa, RSA_get0_q)?;

        if compare(&multiply(&p, &q, &mut self.ctx)?.as_const(), &n) != Ordering::Equal {
            return Err(KeyPairComponentsError::ModulusMismatch);
        }
        Ok(())
    }

    fn check_coprime(&mut self) -> Result<(), KeyPairComponentsError> {
        let e = component!(self.rsa, RSA_get0_e)?;

        if !is_one(&gcd(&e, &self.p_minus_1.as_const(), &mut self.ctx)?) {
            return Err(KeyPairComponentsError::PNotCoprime);
        }
        if !is_one(&gcd(&e, &self.q_minus_1.as_const(), &mut self.ctx)?) {
            return Err(KeyPairComponentsError::QNotCoprime);
        }
        Ok(())
    }

    fn check_private_exponent_range(
        &mut self,
        prime_bits: c_uint,
    ) -> Result<(), KeyPairComponentsError> {
        let d = component!(self.rsa, RSA_get0_d)?;

        // This also bounds the size of `d` in the multiplication.
        if num_bits(&d) > 2 * prime_bits
            || compare(&d, &power_of_2(prime_bits)?.as_const()) != Ordering::Greater
        {
            return Err(KeyPairComponentsError::PrivateExponentRange);
        }

        // lcm(p - 1, q - 1) = (p - 1) * (q - 1) / gcd(p - 1, q - 1). Multiply `d` by the gcd
        // instead of dividing.
        let p_minus_1 = self.p_minus_1.as_const();
        let q_minus_1 = self.q_minus_1.as_const();
        let gcd = gcd(&p_minus_1, &q_minus_1, &mut self.ctx)?;
        let d_gcd = multiply(&d, &gcd.as_const(), &mut self.ctx)?;
        let totient = multiply(&p_minus_1, &q_minus_1, &mut self.ctx)?;
        if compare(&d_gcd.as_const(), &totient.as_const()) != Ordering::Less {
            return Err(KeyPairComponentsError::PrivateExponentRange);
        }

        Ok(())
    }

    /// Returns which of the components rejected by `RSA_check_key` is inconsistent.
    // The bindings use the standard RSA component names.
    #[allow(clippy::similar_names)]
    fn find_inconsistency(&mut self) -> Result<KeyPairComponentsError, ()> {
        let p = component!(self.rsa, RSA_get0_p)?;
        let q = component!(self.rsa, RSA_get0_q)?;
        let e = component!(self.rsa, RSA_get0_e)?;
        let d = component!(self.rsa, RSA_get0_d)?;
        let dmp1 = component!(self.rsa, RSA_get0_dmp1)?;
        let dmq1 = component!(self.rsa, RSA_get0_dmq1)?;
        let iqmp = component!(self.rsa, RSA_get0_iqmp)?;
        let p_minus_1 = self.p_minus_1.as_const();
        let q_minus_1 = self.q_minus_1.as_const();
        let ctx = &mut self.ctx;

        // d * e is 1 modulo the least common multiple if it is 1 modulo both p - 1 and q - 1.
        let product = multiply(&d, &e, ctx)?;
        if !is_one(&remainder(&product.as_const(), &p_minus_1, ctx)?)
            || !is_one(&remainder(&product.as_const(), &q_minus_1, ctx)?)
        {
            return Ok(KeyPairComponentsError::PrivateExponentMismatch);
        }

        if compare(&remainder(&d, &p_minus_1, ctx)?.as_const(), &dmp1) != Ordering::Equal {
            return Ok(KeyPairComponentsError::DPMismatch);
        }
        if compare(&remainder(&d, &q_minus_1, ctx)?.as_const(), &dmq1) != Ordering::Equal {
            return Ok(KeyPairComponentsError::DQMismatch);
        }

        if compare(&iqmp, &p) != Ordering::Less {
            return Ok(KeyPairComponentsError::QInvMismatch);
        }
        let product = multiply(&q, &iqmp, ctx)?;
        if !is_one(&remainder(&product.as_const(), &p, ctx)?) {
            return Ok(KeyPairComponentsError::QInvMismatch);
        }

        Ok(KeyPairComponentsError::Unspecified)
    }

    fn check_primality(&mut self) -> Result<(), KeyPairComponentsError> {
        let p = component!(self.rsa, RSA_get0_p)?;
        let q = component!(self.rsa, RSA_get0_q)?;

        if !is_prime(&p, &mut self.ctx)? {
            return Err(KeyPairComponentsError::PNotPrime);
        }
        if !is_prime(&q, &mut self.ctx)? {
            return Err(KeyPairComponentsError::QNotPrime);
        }
        Ok(())
    }
}

fn one() -> Result<ConstPointer<'static, BIGNUM>, ()> {
    unsafe { ConstPointer::new_static(BN_value_one()) }
}

fn num_bits(a: &ConstPointer<BIGNUM>) -> c_uint {
    unsafe { BN_num_bits(a.as_const_ptr()) }
}

fn is_one(a: &LcPtr<BIGNUM>) -> bool {
    1 == unsafe { BN_is_one(a.as_const_ptr()) }
}

fn compare(a: &ConstPointer<BIGNUM>, b: &ConstPointer<BIGNUM>) -> Ordering {
    unsafe { BN_cmp(a.as_const_ptr(), b.as_const_ptr()) }.cmp(&0)
}

/// Calls `f` with a new `BIGNUM` for the result. `f` returns 1 on success.
fn calculate(f: impl FnOnce(*mut BIGNUM) -> c_int) -> Result<LcPtr<BIGNUM>, ()> {
    let mut result = LcPtr::new(unsafe { BN_new() })?;
    if 1 != f(result.as_mut_ptr()) {
        return Err(());
    }
    Ok(result)
}

fn power_of_2(exponent: c_uint) -> Result<LcPtr<BIGNUM>, ()> {
    let exponent = c_int::try_from(exponent).map_err(|_| ())?;
    calculate(|r| unsafe { BN_set_bit(r, exponent) })
}

fn subtract(a: &ConstPointer<BIGNUM>, b: &ConstPointer<BIGNUM>) -> Result<LcPtr<BIGNUM>, ()> {
    calculate(|r| unsafe { BN_sub(r, a.as_const_ptr(), b.as_const_ptr()) })
}

fn multiply(
    a: &ConstPointer<BIGNUM>,
    b: &ConstPointer<BIGNUM>,
    ctx: &mut LcPtr<BN_CTX>,
) -> Result<LcPtr<BIGNUM>, ()> {
    calculate(|r| unsafe { BN_mul(r, a.as_const_ptr(), b.as_const_ptr(), ctx.as_mut_ptr()) })
}

fn square(a: &ConstPointer<BIGNUM>, ctx: &mut LcPtr<BN_CTX>) -> Result<LcPtr<BIGNUM>, ()> {
    calculate(|r| unsafe { BN_sqr(r, a.as_const_ptr(), ctx.as_mut_ptr()) })
}

fn gcd(
    a: &ConstPointer<BIGNUM>,
    b: &ConstPointer<BIGNUM>,
    ctx: &mut LcPtr<BN_CTX>,
) -> Result<LcPtr<BIGNUM>, ()> {
    calculate(|r| unsafe { BN_gcd(r, a.as_const_ptr(), b.as_const_ptr(), ctx.as_mut_ptr()) })
}

/// Returns `a mod b`. This is not constant-time.
fn remainder(
    a: &ConstPointer<BIGNUM>,
    b: &ConstPointer<BIGNUM>,
    ctx: &mut LcPtr<BN_CTX>,
) -> Result<LcPtr<BIGNUM>, ()> {
    calculate(|r| unsafe {
        BN_div(
            null_mut(),
            r,
            a.as_const_ptr(),
            b.as_const_ptr(),
            ctx.as_mut_ptr(),
        )
    })
}

fn is_prime(candidate: &ConstPointer<BIGNUM>, ctx: &mut LcPtr<BN_CTX>) -> Result<bool, ()> {
    let mut is_probably_prime: c_int = 0;
    if 1 != unsafe {
        BN_primality_test(
            &mut is_probably_prime,
            candidate.as_const_ptr(),
            BN_prime_checks_for_validation,
            ctx.as_mut_ptr(),
            1,
            null_mut(),
        )
    } {
        return Err(());
    }
    Ok(is_probably_prime == 1)
}
