// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use super::MU_LEN;
use crate::aws_lc::{EVP_DigestFinalXOF, EVP_DigestInit_ex, EVP_DigestUpdate, EVP_shake256};
use crate::digest::digest_ctx::DigestContext;
use crate::error::Unspecified;
use crate::fips::indicator_check;
use core::ptr::null_mut;

/// The length of the ML-DSA public key hash (`ML_DSA_TRBYTES`).
pub(super) const TR_LEN: usize = 64;

#[derive(Clone)]
struct Shake256(DigestContext);

impl Shake256 {
    fn new() -> Result<Self, Unspecified> {
        let mut ctx = DigestContext::new_uninit();
        if 1 != unsafe { EVP_DigestInit_ex(ctx.as_mut_ptr(), EVP_shake256(), null_mut()) } {
            return Err(Unspecified);
        }
        Ok(Self(ctx))
    }

    fn update(&mut self, data: &[u8]) -> Result<(), Unspecified> {
        if 1 != unsafe { EVP_DigestUpdate(self.0.as_mut_ptr(), data.as_ptr().cast(), data.len()) } {
            return Err(Unspecified);
        }
        Ok(())
    }

    fn finish(mut self, output: &mut [u8]) -> Result<(), Unspecified> {
        if 1 != unsafe {
            EVP_DigestFinalXOF(self.0.as_mut_ptr(), output.as_mut_ptr(), output.len())
        } {
            return Err(Unspecified);
        }
        Ok(())
    }
}

pub(super) fn compute_tr(raw_public_key: &[u8]) -> Result<[u8; TR_LEN], Unspecified> {
    let mut tr = [0u8; TR_LEN];
    let mut shake = Shake256::new()?;
    shake.update(raw_public_key)?;
    shake.finish(&mut tr)?;
    Ok(tr)
}

#[derive(Clone)]
pub(super) struct MuHasher(Shake256);

impl MuHasher {
    pub(super) fn new(tr: &[u8; TR_LEN], context: &[u8]) -> Result<Self, Unspecified> {
        // FIPS 204 pure mode: tr || 0x00 || len(context) || context || message.
        let context_len = u8::try_from(context.len())?;
        let mut shake = Shake256::new()?;
        shake.update(tr)?;
        shake.update(&[0, context_len])?;
        shake.update(context)?;
        Ok(Self(shake))
    }

    pub(super) fn update(&mut self, data: &[u8]) -> Result<(), Unspecified> {
        self.0.update(data)
    }

    pub(super) fn finish(self) -> Result<[u8; MU_LEN], Unspecified> {
        let mut mu = [0; MU_LEN];
        // Report the completed derivation, not the setup-time hash of the public key.
        indicator_check!(self.0.finish(&mut mu))?;
        Ok(mu)
    }
}
