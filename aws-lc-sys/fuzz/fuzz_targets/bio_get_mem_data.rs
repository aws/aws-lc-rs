#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // BIO_get_mem_data hands out a raw pointer into the BIO's buffer;
    // writing arbitrary fuzz bytes (including NULs) through a memory
    // BIO and reading them back must round-trip exactly, and the
    // returned length must match what was written.
    if data.is_empty() || data.len() > 1 << 16 {
        return;
    }
    unsafe {
        let bio = aws_lc_sys::BIO_new(aws_lc_sys::BIO_s_mem());
        if bio.is_null() {
            return;
        }
        let len = i32::try_from(data.len()).expect("length bounded above");
        let written = aws_lc_sys::BIO_write(bio, data.as_ptr().cast(), len);
        assert_eq!(written, len);
        let mut ptr: *mut std::ffi::c_char = core::ptr::null_mut();
        let read_len = aws_lc_sys::BIO_get_mem_data(bio, &mut ptr);
        assert_eq!(read_len as usize, data.len());
        assert!(!ptr.is_null());
        let read_back = core::slice::from_raw_parts(ptr.cast::<u8>(), data.len());
        assert_eq!(read_back, data);
        aws_lc_sys::BIO_free(bio);
    }
});
