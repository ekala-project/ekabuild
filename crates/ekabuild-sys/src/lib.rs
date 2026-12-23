//! The only crate allowed `unsafe` (research/README.md Decision 24): adopting
//! inherited file descriptors (systemd `LISTEN_FDS`, the fence fd store, and
//! later `SCM_RIGHTS`). Every `unsafe` block carries a `SAFETY` comment.
#![allow(unsafe_code)]
