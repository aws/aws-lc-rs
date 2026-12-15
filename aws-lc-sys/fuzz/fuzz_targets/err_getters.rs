#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Every 4-byte chunk is a packed error code; feed it to all the
    // ERR_GET_* accessors (including the *_RUST symbols defined in
    // src/lib.rs). These are pure bit operations and must never panic
    // or invoke UB for any input.
    for chunk in data.chunks_exact(4) {
        let packed = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let lib = aws_lc_sys::ERR_GET_LIB(packed);
        let reason = aws_lc_sys::ERR_GET_REASON(packed);
        let func = aws_lc_sys::ERR_GET_FUNC(packed);
        assert_eq!(lib, aws_lc_sys::aws_lc_0_48_0_ERR_GET_LIB_RUST(packed));
        assert_eq!(
            reason,
            aws_lc_sys::aws_lc_0_48_0_ERR_GET_REASON_RUST(packed)
        );
        assert_eq!(func, aws_lc_sys::aws_lc_0_48_0_ERR_GET_FUNC_RUST(packed));
        assert!((0..=0xFF).contains(&lib));
        assert!((0..=0xFFF).contains(&reason));
        assert_eq!(func, 0);
    }
});
