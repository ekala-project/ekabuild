#![no_main]
//! `sync_stream`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::sync_stream`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::sync_stream(data));
