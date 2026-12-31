#![no_main]
//! `private_ops`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::private_ops`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::private_ops(data));
