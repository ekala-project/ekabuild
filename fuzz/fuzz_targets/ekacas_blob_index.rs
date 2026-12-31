#![no_main]
//! `ekacas_blob_index`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::ekacas_blob_index`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::ekacas_blob_index(data));
