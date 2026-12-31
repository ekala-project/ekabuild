#![no_main]
//! `sync_roundtrip`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::sync_roundtrip`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::sync_roundtrip(data));
