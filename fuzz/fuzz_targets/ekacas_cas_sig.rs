#![no_main]
//! `ekacas_cas_sig`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_cas_sig`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_cas_sig(data));
