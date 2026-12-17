// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

/// An opaque C stdio stream, used only behind raw pointers.
///
/// Create and manage streams through the same C runtime as the linked AWS-LC.
/// This Rust type does not describe the stream's size, alignment, or contents;
/// do not allocate or access a stream through its Rust representation.
#[repr(C)]
#[allow(clippy::upper_case_acronyms)]
pub struct FILE {
    _private: [u8; 0],
    _marker: core::marker::PhantomData<(*mut u8, core::marker::PhantomPinned)>,
}
