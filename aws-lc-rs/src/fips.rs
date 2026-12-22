// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Reports the AWS-LC FIPS service indicator for a call on the current thread.

/// Observation of the AWS-LC FIPS service indicator.
#[cfg(feature = "fips")]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceStatus {
    /// The indicator recorded an approved service during the call.
    Approved,
    /// The indicator did not report an approved service during the call.
    NotIndicated,
    /// The linked library did not report that FIPS mode was enabled.
    Unavailable,
}

/// Runs `op` once and returns its value and the service indicator observation.
///
/// For a per-service observation, `op` should execute one synchronous AWS-LC
/// service on the current thread. The module counts services on that thread.
/// If `op` calls multiple services, `Approved` only says that the indicator
/// changed during the closure. Work performed on another thread, or deferred
/// until after the closure returns, is outside this check.
///
/// The closure still runs when the service indicator is unavailable. The
/// service status is independent of the closure's return value. Consult the
/// module's security policy when determining which services and parameters are
/// approved for your use.
///
/// # Examples
///
/// ```
/// use aws_lc_rs::digest;
/// use aws_lc_rs::fips::{check_approved, ServiceStatus};
///
/// let (digest, status) = check_approved(|| digest::digest(&digest::SHA256, b"message"));
/// assert_eq!(digest.as_ref().len(), 32);
/// if aws_lc_rs::try_fips_mode().is_ok() {
///     assert_eq!(status, ServiceStatus::Approved);
/// } else {
///     assert_eq!(status, ServiceStatus::Unavailable);
/// }
/// ```
#[cfg(feature = "fips")]
pub fn check_approved<T>(op: impl FnOnce() -> T) -> (T, ServiceStatus) {
    let (value, count) = count_approved(op);
    let status = match count {
        Some(0) => ServiceStatus::NotIndicated,
        Some(_) => ServiceStatus::Approved,
        None => ServiceStatus::Unavailable,
    };
    (value, status)
}

/// Runs `op` once and returns its value and the number of increments of the
/// AWS-LC service indicator on the calling thread during the operation.
///
/// `Some(0)` means no increment was recorded. `None` means the library did not
/// report that FIPS mode was enabled. The closure runs in either case. The
/// difference is computed modulo the native counter's unsigned 64-bit width.
///
/// Nested observations include the increments recorded inside their scope.
/// Work on another thread or deferred until after the closure returns does not
/// contribute to the count. The count does not identify the services or
/// indicate whether every service in the closure was approved.
///
/// # Examples
///
/// ```
/// use aws_lc_rs::{digest, fips::count_approved, try_fips_mode};
///
/// let (value, count) = count_approved(|| digest::digest(&digest::SHA256, b"message"));
/// assert_eq!(value.as_ref().len(), 32);
/// let expected = if try_fips_mode().is_ok() { Some(1) } else { None };
/// assert_eq!(count, expected);
/// ```
#[cfg(feature = "fips")]
pub fn count_approved<T>(op: impl FnOnce() -> T) -> (T, Option<u64>) {
    if crate::try_fips_mode().is_err() {
        return (op(), None);
    }

    let before = service_indicator_before_call();
    let value = op();
    let count = service_indicator_after_call().wrapping_sub(before);
    (value, Some(count))
}

/// Retrieve the FIPS module service status.
#[allow(dead_code)] // appease clippy
#[cfg(all(feature = "fips", debug_assertions))]
pub(crate) fn get_fips_service_status() -> FipsServiceStatus<()> {
    if let Some(status) = indicator::get_status() {
        if status {
            FipsServiceStatus::Approved(())
        } else {
            FipsServiceStatus::NonApproved(())
        }
    } else {
        FipsServiceStatus::Unset(())
    }
}

#[inline]
pub(crate) fn set_fips_service_status_unapproved() {
    #[cfg(all(feature = "fips", debug_assertions))]
    indicator::set_unapproved();
}

#[allow(dead_code)]
#[cfg(all(feature = "fips", debug_assertions))]
#[inline]
pub(crate) fn clear_fips_service_status() {
    indicator::clear();
}

#[cfg(all(feature = "fips", debug_assertions))]
pub(crate) mod indicator {
    use core::cell::Cell;

    thread_local! {
        static STATUS_INDICATOR: Cell<Option<bool>> = const { Cell::new(None) };
    }

    // Retrieves and returns the current indicator status while resetting the indicator
    // for future calls.
    pub fn get_status() -> Option<bool> {
        STATUS_INDICATOR.with(|v| {
            let swap = Cell::new(None);
            v.swap(&swap);
            swap.take()
        })
    }

    pub fn set_approved() {
        STATUS_INDICATOR.with(|v| v.set(Some(true)));
    }

    pub fn set_unapproved() {
        STATUS_INDICATOR.with(|v| v.set(Some(false)));
    }

    pub fn clear() {
        STATUS_INDICATOR.with(|v| v.set(None));
    }
}

#[cfg(feature = "fips")]
#[inline]
pub(crate) fn service_indicator_before_call() -> u64 {
    // SAFETY: This function takes no arguments and reads the thread-local indicator.
    unsafe { aws_lc::FIPS_service_indicator_before_call() }
}

#[cfg(feature = "fips")]
#[inline]
pub(crate) fn service_indicator_after_call() -> u64 {
    // SAFETY: This function takes no arguments and reads the thread-local indicator.
    unsafe { aws_lc::FIPS_service_indicator_after_call() }
}

/// The FIPS Module Service Status
#[allow(dead_code)] // appease clippy
#[cfg(all(feature = "fips", debug_assertions))]
#[allow(clippy::module_name_repetitions)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FipsServiceStatus<R> {
    /// Indicates that the current thread is using approved FIPS cryptographic services.
    Approved(R),

    /// Indicates that the current thread has used non-approved FIPS cryptographic services.
    /// The service indicator status can be reset using `reset_fips_service_status`.
    /// `reset_fips_service_status` will return `NonApprovedMode` if the service used a non-approved
    /// service, and automatically resets the service status for you.
    NonApproved(R),

    /// Indicates that the service indicator is not set
    Unset(R),
}

#[cfg(all(feature = "fips", debug_assertions))]
impl<R> FipsServiceStatus<R> {
    /// Maps a `ServiceStatus<R>` to a `ServiceStatus<S>` by applying a function to a contained value.
    #[allow(dead_code)]
    pub fn map<S, F>(self, op: F) -> FipsServiceStatus<S>
    where
        F: FnOnce(R) -> S,
    {
        match self {
            FipsServiceStatus::Approved(v) => FipsServiceStatus::Approved(op(v)),
            FipsServiceStatus::NonApproved(v) => FipsServiceStatus::NonApproved(op(v)),
            FipsServiceStatus::Unset(v) => FipsServiceStatus::Unset(op(v)),
        }
    }
}

macro_rules! indicator_check {
    ($function:expr) => {{
        #[cfg(all(feature = "fips", debug_assertions))]
        {
            use crate::fips::{service_indicator_after_call, service_indicator_before_call};
            let before = service_indicator_before_call();
            let result = $function;
            let after = service_indicator_after_call();
            if before == after {
                crate::fips::indicator::set_unapproved();
                result
            } else {
                crate::fips::indicator::set_approved();
                result
            }
        }
        #[cfg(any(not(feature = "fips"), not(debug_assertions)))]
        {
            $function
        }
    }};
}

pub(crate) use indicator_check;

#[allow(unused_macros)]
#[cfg(all(feature = "fips", debug_assertions))]
macro_rules! check_fips_service_status {
    ($function:expr) => {{
        // Clear the current indicator status first by retrieving it
        use $crate::fips::{clear_fips_service_status, get_fips_service_status};
        clear_fips_service_status();
        // do the expression
        let result = $function;
        // Check indicator after expression
        get_fips_service_status().map(|()| result)
    }};
}

#[allow(unused_imports)]
#[cfg(all(feature = "fips", debug_assertions))]
pub(crate) use check_fips_service_status;

#[allow(unused_macros)]
#[cfg(all(feature = "fips", debug_assertions))]
macro_rules! assert_fips_status_indicator {
    ($function:expr, $expect:path) => {
        assert_fips_status_indicator!($function, $expect, "unexpected service indicator")
    };
    ($function:expr, $expect:path, $message:literal) => {{
        match crate::fips::check_fips_service_status!($function) {
            $expect(v) => v,
            _ => panic!($message),
        }
    }};
}

#[allow(unused_imports)]
#[cfg(all(feature = "fips", debug_assertions))]
pub(crate) use assert_fips_status_indicator;

#[cfg(test)]
mod tests {

    #[cfg(feature = "fips")]
    mod check_approved {
        use crate::digest::{digest, Context, SHA256};
        use crate::fips::{check_approved, count_approved, ServiceStatus};

        fn expected_count(count: u64) -> Option<u64> {
            // The native build can disable FIPS mode independently of Cargo features.
            crate::try_fips_mode().ok().map(|()| count)
        }

        #[test]
        fn approved_digest_keeps_the_result() {
            let mut ctx = Context::new(&SHA256);
            ctx.update(b"message");
            let (result, status) = check_approved(|| ctx.finish());
            assert_eq!(result.as_ref(), digest(&SHA256, b"message").as_ref());
            let expected_status = if expected_count(1).is_some() {
                ServiceStatus::Approved
            } else {
                ServiceStatus::Unavailable
            };
            assert_eq!(status, expected_status);
        }

        #[test]
        fn unchanged_indicator_does_not_report_approval() {
            let mut calls = 0;
            let result = check_approved(|| {
                calls += 1;
                17
            });
            assert_eq!(calls, 1);
            let expected_status = if expected_count(0).is_some() {
                ServiceStatus::NotIndicated
            } else {
                ServiceStatus::Unavailable
            };
            assert_eq!(result, (17, expected_status));
        }

        #[test]
        fn an_approved_service_on_another_thread_does_not_count() {
            let (other_count, local_count) = count_approved(|| {
                std::thread::spawn(|| count_approved(|| digest(&SHA256, b"message")).1)
                    .join()
                    .unwrap()
            });
            assert_eq!(other_count, expected_count(1));
            assert_eq!(local_count, expected_count(0));
        }

        #[test]
        fn count_approved_includes_nested_increments() {
            let ((_, inner_count), outer_count) = count_approved(|| {
                let mut ctx = Context::new(&SHA256);
                ctx.update(b"outer");
                let _digest = ctx.finish();
                count_approved(|| digest(&SHA256, b"inner"))
            });
            assert_eq!(inner_count, expected_count(1));
            assert_eq!(outer_count, expected_count(2));
        }

        #[test]
        fn count_approved_ssh_kdf_records_one_service() {
            use crate::kdf::{get_sshkdf_algorithm, sshkdf, SshkdfAlgorithmId, SshkdfKeyType};

            let algorithm = get_sshkdf_algorithm(SshkdfAlgorithmId::Sha256).unwrap();
            // Derive more than one SHA-256 block using the existing FIPS test inputs.
            let mut output = [0u8; 100];
            let (result, count) = count_approved(|| {
                sshkdf(
                    algorithm,
                    &[1u8; 36],
                    &[2u8; 32],
                    &[3u8; 32],
                    SshkdfKeyType::EncryptionKeyClientToServer,
                    &mut output,
                )
            });
            result.expect("SSH key derivation succeeds");
            assert_eq!(count, expected_count(1));
        }
    }

    #[cfg(all(feature = "fips", feature = "asan"))]
    #[test]
    fn check_approved_reports_unavailable_in_asan_builds() {
        use crate::fips::{check_approved, ServiceStatus};

        // AWS-LC disables FIPS mode in address sanitizer builds.
        let mut calls = 0;
        let result = check_approved(|| {
            calls += 1;
            17
        });
        assert_eq!(calls, 1);
        assert_eq!(result, (17, ServiceStatus::Unavailable));
    }

    #[cfg(all(feature = "fips", feature = "asan"))]
    #[test]
    fn count_approved_reports_unavailable_in_asan_builds() {
        use crate::fips::count_approved;

        let mut calls = 0;
        let result = count_approved(|| {
            calls += 1;
            17
        });
        assert_eq!(calls, 1);
        assert_eq!(result, (17, None));
    }

    #[cfg(all(feature = "fips", debug_assertions))]
    #[test]
    fn test_service_status() {
        use crate::fips::FipsServiceStatus;

        assert_eq!(
            FipsServiceStatus::Approved(true),
            FipsServiceStatus::Approved(()).map(|()| true)
        );
        assert_eq!(
            FipsServiceStatus::NonApproved(true),
            FipsServiceStatus::NonApproved(()).map(|()| true)
        );
        assert_eq!(
            FipsServiceStatus::Unset(true),
            FipsServiceStatus::Unset(()).map(|()| true)
        );
    }
}
