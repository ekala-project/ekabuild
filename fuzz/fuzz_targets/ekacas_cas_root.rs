#![no_main]
//! `ekacas_cas_root`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_cas_root`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_cas_root(data));
