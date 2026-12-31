#![no_main]
//! `sync_request`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::sync_request`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::sync_request(data));
