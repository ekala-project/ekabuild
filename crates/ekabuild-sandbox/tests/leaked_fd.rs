//! An inheritable fd in the daemon must not reach the builder: the helper
//! marks every fd above 2 close-on-exec (upstream's `closeExtraFDs`,
//! concern 31). Its own test binary, because the leaked fd would reach
//! every helper spawned by concurrent tests.

mod common;

use std::os::fd::AsRawFd;

use ekabuild_sandbox::BuilderStatus;

#[test]
fn inheritable_fd_does_not_reach_the_builder() {
    let dir = tempfile::tempdir().unwrap();
    let file = tempfile::tempfile().unwrap();
    rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::empty()).unwrap();
    let fd = file.as_raw_fd();
    let out = common::run(&common::sh_spec(
        &format!("[ -e /proc/self/fd/{fd} ] && echo leaked || echo closed"),
        dir.path(),
    ));
    drop(file);
    assert_eq!(
        out.report.status,
        Some(BuilderStatus::Exited { code: 0 }),
        "{:?} {:?}",
        out.report,
        String::from_utf8_lossy(&out.log)
    );
    assert_eq!(out.builder_output().trim(), "closed");
}
