#![no_main]
//! `worker_session`: see `ekabuild_fuzz::TARGETS` and `ekabuild_fuzz::checks::worker_session`.

libfuzzer_sys::fuzz_target!(|data: &[u8]| ekabuild_fuzz::checks::worker_session(data));
