#![no_main]
//! `nar_ingest`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::nar_ingest`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::nar_ingest(data));
