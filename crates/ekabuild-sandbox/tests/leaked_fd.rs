//! An inheritable fd in the daemon must not reach the builder: the helper
//! refuses to run. Its own test binary, because the leaked fd would reach
//! every helper spawned by concurrent tests.

mod common;

use std::os::unix::process::ExitStatusExt;

use ekabuild_sandbox::EXIT_SETUP_FAILED;

#[test]
fn inheritable_fd_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = tempfile::tempfile().unwrap();
    rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::empty()).unwrap();
    let out = common::run(&common::sh_spec("echo should-not-run", dir.path()));
    drop(file);
    assert_eq!(
        out.status.code(),
        Some(EXIT_SETUP_FAILED),
        "{:?}",
        out.status.signal()
    );
    let err = out.report.setup_error.as_deref().unwrap();
    assert!(err.contains("not close-on-exec"), "{err}");
    assert!(
        out.log.starts_with(b"\x01"),
        "{:?}",
        String::from_utf8_lossy(&out.log)
    );
    assert!(!String::from_utf8_lossy(&out.log).contains("should-not-run"));
    assert_eq!(out.report.status, None);
}
