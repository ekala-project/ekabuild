#![no_main]
//! `cas_record_stream`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::cas_record_stream`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::cas_record_stream(data));
