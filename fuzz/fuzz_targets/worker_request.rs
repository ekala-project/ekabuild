#![no_main]
//! `worker_request`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::worker_request`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::worker_request(data));
