#![no_main]
//! `narinfo`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::narinfo`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::narinfo(data));
