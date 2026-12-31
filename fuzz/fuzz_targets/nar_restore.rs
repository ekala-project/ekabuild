#![no_main]
//! `nar_restore`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::nar_restore`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::nar_restore(data));
