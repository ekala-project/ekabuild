//! The seccomp filter of `filter-syscalls` (§4.4), generated as classic BPF
//! without libseccomp. Mirrors upstream's `setupSeccomp`
//! (`nix:src/libstore/linux/build/linux-derivation-builder.cc`):
//!
//! - `chmod`, `fchmod`, `fchmodat` and `fchmodat2` with `S_ISUID` or
//!   `S_ISGID` in the mode fail with `EPERM`;
//! - `{,l,f}{get,set,list}xattr` fail with `ENOTSUP`;
//! - everything else is allowed;
//! - the native architecture is filtered, plus x86 and x32 on x86_64 and arm
//!   on aarch64. A syscall from any other architecture kills the thread,
//!   libseccomp's default bad-arch action (`SCMP_ACT_KILL`).
//!
//! The kernel installs the program with
//! [`ekabuild_sys::sandbox::install_seccomp_filter`].

pub use ekabuild_sys::sandbox::SockFilter;

// Classic BPF opcodes (`linux/bpf_common.h`).
/// `BPF_LD | BPF_W | BPF_ABS` (0x00 | 0x00 | 0x20).
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JA: u16 = 0x05;
const BPF_JMP_JEQ_K: u16 = 0x05 | 0x10;
const BPF_JMP_JGE_K: u16 = 0x05 | 0x30;
const BPF_JMP_JSET_K: u16 = 0x05 | 0x40;
const BPF_RET_K: u16 = 0x06;

/// `SECCOMP_RET_*` (`linux/seccomp.h`).
pub const SECCOMP_RET_KILL_THREAD: u32 = 0;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// `EPERM` and `ENOTSUP` (= `EOPNOTSUPP`), the same on every supported arch.
pub const EPERM: u32 = 1;
pub const ENOTSUP: u32 = 95;

const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;

/// Offsets in `struct seccomp_data`: `nr`, `arch`, then `args[6]` (u64) at 16.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
/// The low 32 bits of `args[i]` (all supported arches are little-endian).
const fn off_arg_lo(i: u32) -> u32 {
    16 + 8 * i
}

/// `__X32_SYSCALL_BIT`.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// An architecture (syscall ABI) the filter covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Arch {
    X86_64,
    /// x32 shares `AUDIT_ARCH_X86_64`; its syscall numbers carry
    /// [`X32_SYSCALL_BIT`].
    X32,
    X86,
    Aarch64,
    Arm,
}

/// Syscall numbers the filter needs, per arch (`asm/unistd*.h`).
struct Table {
    /// `(nr, index of the mode argument)`.
    chmods: &'static [(u32, u32)],
    xattrs: [u32; 9],
}

const X86_64: Table = Table {
    chmods: &[(90, 1), (91, 1), (268, 2), (452, 2)],
    xattrs: [188, 189, 190, 191, 192, 193, 194, 195, 196],
};
const X32: Table = Table {
    chmods: &[
        (X32_SYSCALL_BIT | 90, 1),
        (X32_SYSCALL_BIT | 91, 1),
        (X32_SYSCALL_BIT | 268, 2),
        (X32_SYSCALL_BIT | 452, 2),
    ],
    xattrs: [
        X32_SYSCALL_BIT | 188,
        X32_SYSCALL_BIT | 189,
        X32_SYSCALL_BIT | 190,
        X32_SYSCALL_BIT | 191,
        X32_SYSCALL_BIT | 192,
        X32_SYSCALL_BIT | 193,
        X32_SYSCALL_BIT | 194,
        X32_SYSCALL_BIT | 195,
        X32_SYSCALL_BIT | 196,
    ],
};
const X86: Table = Table {
    chmods: &[(15, 1), (94, 1), (306, 2), (452, 2)],
    xattrs: [226, 227, 228, 229, 230, 231, 232, 233, 234],
};
/// The generic table: no `chmod`.
const AARCH64: Table = Table {
    chmods: &[(52, 1), (53, 2), (452, 2)],
    xattrs: [5, 6, 7, 8, 9, 10, 11, 12, 13],
};
const ARM: Table = Table {
    chmods: &[(15, 1), (94, 1), (333, 2), (452, 2)],
    xattrs: [226, 227, 228, 229, 230, 231, 232, 233, 234],
};

impl Arch {
    /// `AUDIT_ARCH_*` (`linux/audit.h`).
    pub const fn audit_arch(self) -> u32 {
        match self {
            Arch::X86_64 | Arch::X32 => 0xc000_003e,
            Arch::X86 => 0x4000_0003,
            Arch::Aarch64 => 0xc000_00b7,
            Arch::Arm => 0x4000_0028,
        }
    }

    fn table(self) -> &'static Table {
        match self {
            Arch::X86_64 => &X86_64,
            Arch::X32 => &X32,
            Arch::X86 => &X86,
            Arch::Aarch64 => &AARCH64,
            Arch::Arm => &ARM,
        }
    }

    /// The arches upstream filters on a host of `target_arch`: native plus
    /// x86 and x32 on x86_64, plus arm on aarch64. `None` elsewhere.
    pub fn for_host(target_arch: &str) -> Option<&'static [Arch]> {
        match target_arch {
            "x86_64" => Some(&[Arch::X86_64, Arch::X86, Arch::X32]),
            "aarch64" => Some(&[Arch::Aarch64, Arch::Arm]),
            _ => None,
        }
    }

    /// [`Arch::for_host`] of the architecture this binary was built for.
    pub fn native() -> Option<&'static [Arch]> {
        Self::for_host(std::env::consts::ARCH)
    }
}

/// The program could not be generated.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum FilterError {
    #[error("seccomp filtering is not supported on this architecture ({0})")]
    UnsupportedArch(&'static str),
    #[error("no architectures given")]
    NoArch,
    #[error("seccomp program too large: a jump spans {0} instructions")]
    TooLarge(usize),
}

/// The upstream filter for this host ([`Arch::native`]).
pub fn native_filter() -> Result<Vec<SockFilter>, FilterError> {
    let arches = Arch::native().ok_or(FilterError::UnsupportedArch(std::env::consts::ARCH))?;
    filter_for(arches)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Label {
    Section(u32),
    /// The end of one chmod rule (unique per rule).
    Skip(usize),
    X32,
    Allow,
    Eperm,
    Enotsup,
    Kill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Next,
    To(Label),
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Stmt {
        code: u16,
        k: u32,
    },
    Jump {
        code: u16,
        k: u32,
        jt: Target,
        jf: Target,
    },
    Ja(Label),
    Mark(Label),
}

/// The upstream filter for exactly these arches (in any order; duplicates
/// are ignored).
pub fn filter_for(arches: &[Arch]) -> Result<Vec<SockFilter>, FilterError> {
    let mut arches = arches.to_vec();
    arches.sort_unstable();
    arches.dedup();
    if arches.is_empty() {
        return Err(FilterError::NoArch);
    }
    let has = |a: Arch| arches.contains(&a);
    // One section per audit arch, in order of first appearance.
    let mut audits: Vec<u32> = Vec::new();
    for a in &arches {
        if !audits.contains(&a.audit_arch()) {
            audits.push(a.audit_arch());
        }
    }

    let mut ops = vec![Op::Stmt {
        code: BPF_LD_W_ABS,
        k: OFF_ARCH,
    }];
    for audit in &audits {
        ops.push(Op::Jump {
            code: BPF_JMP_JEQ_K,
            k: *audit,
            jt: Target::To(Label::Section(*audit)),
            jf: Target::Next,
        });
    }
    ops.push(Op::Ja(Label::Kill));

    for audit in &audits {
        ops.push(Op::Mark(Label::Section(*audit)));
        ops.push(Op::Stmt {
            code: BPF_LD_W_ABS,
            k: OFF_NR,
        });
        if *audit == Arch::X86_64.audit_arch() {
            // Numbers with the x32 bit are x32 syscalls (libseccomp's split).
            let to_x32 = if has(Arch::X32) {
                Label::X32
            } else {
                Label::Kill
            };
            let rest = if has(Arch::X86_64) {
                Target::Next
            } else {
                Target::To(Label::Kill)
            };
            ops.push(Op::Jump {
                code: BPF_JMP_JGE_K,
                k: X32_SYSCALL_BIT,
                jt: Target::To(to_x32),
                jf: rest,
            });
            if has(Arch::X86_64) {
                rules(&mut ops, Arch::X86_64.table());
            }
            if has(Arch::X32) {
                ops.push(Op::Mark(Label::X32));
                rules(&mut ops, Arch::X32.table());
            }
        } else {
            for a in arches.iter().filter(|a| a.audit_arch() == *audit) {
                rules(&mut ops, a.table());
            }
        }
    }

    ops.push(Op::Mark(Label::Allow));
    ops.push(Op::Stmt {
        code: BPF_RET_K,
        k: SECCOMP_RET_ALLOW,
    });
    ops.push(Op::Mark(Label::Eperm));
    ops.push(Op::Stmt {
        code: BPF_RET_K,
        k: SECCOMP_RET_ERRNO | EPERM,
    });
    ops.push(Op::Mark(Label::Enotsup));
    ops.push(Op::Stmt {
        code: BPF_RET_K,
        k: SECCOMP_RET_ERRNO | ENOTSUP,
    });
    ops.push(Op::Mark(Label::Kill));
    ops.push(Op::Stmt {
        code: BPF_RET_K,
        k: SECCOMP_RET_KILL_THREAD,
    });
    assemble(&ops)
}

/// One arch's rules; `A` holds the syscall number on entry. Ends with a jump
/// to `Allow`.
fn rules(ops: &mut Vec<Op>, t: &Table) {
    for nr in t.xattrs {
        ops.push(Op::Jump {
            code: BPF_JMP_JEQ_K,
            k: nr,
            jt: Target::To(Label::Enotsup),
            jf: Target::Next,
        });
    }
    for &(nr, arg) in t.chmods {
        let skip = Label::Skip(ops.len());
        // Not this syscall: skip the 4 instructions of its check.
        ops.push(Op::Jump {
            code: BPF_JMP_JEQ_K,
            k: nr,
            jt: Target::Next,
            jf: Target::To(skip),
        });
        ops.push(Op::Stmt {
            code: BPF_LD_W_ABS,
            k: off_arg_lo(arg),
        });
        // SCMP_CMP_MASKED_EQ(perm, perm) for a single-bit perm is a bit test.
        for perm in [S_ISUID, S_ISGID] {
            ops.push(Op::Jump {
                code: BPF_JMP_JSET_K,
                k: perm,
                jt: Target::To(Label::Eperm),
                jf: Target::Next,
            });
        }
        ops.push(Op::Ja(Label::Allow));
        ops.push(Op::Mark(skip));
    }
    ops.push(Op::Ja(Label::Allow));
}

/// Resolve labels into relative jumps. All jumps go forward, to the first
/// mark of the label after the jump.
fn assemble(ops: &[Op]) -> Result<Vec<SockFilter>, FilterError> {
    // Instruction index of every op (marks take no slot).
    let mut index = Vec::with_capacity(ops.len());
    let mut n = 0usize;
    for op in ops {
        index.push(n);
        if !matches!(op, Op::Mark(_)) {
            n += 1;
        }
    }
    let resolve = |from_op: usize, label: Label| -> Result<usize, FilterError> {
        let at = index[from_op];
        let target = ops[from_op..]
            .iter()
            .enumerate()
            .find_map(|(i, op)| match op {
                Op::Mark(l) if *l == label => Some(index[from_op + i]),
                _ => None,
            })
            .ok_or(FilterError::TooLarge(usize::MAX))?;
        Ok(target - at - 1)
    };
    let short = |off: usize| u8::try_from(off).map_err(|_| FilterError::TooLarge(off));
    let mut out = Vec::with_capacity(n);
    for (i, op) in ops.iter().enumerate() {
        match *op {
            Op::Mark(_) => {}
            Op::Stmt { code, k } => out.push(SockFilter {
                code,
                jt: 0,
                jf: 0,
                k,
            }),
            Op::Jump { code, k, jt, jf } => {
                let off = |t: Target| match t {
                    Target::Next => Ok(0),
                    Target::To(l) => resolve(i, l).and_then(short),
                };
                out.push(SockFilter {
                    code,
                    jt: off(jt)?,
                    jf: off(jf)?,
                    k,
                });
            }
            Op::Ja(l) => {
                let off = resolve(i, l)?;
                out.push(SockFilter {
                    code: BPF_JMP_JA,
                    jt: 0,
                    jf: 0,
                    k: u32::try_from(off).map_err(|_| FilterError::TooLarge(off))?,
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A classic-BPF interpreter for the opcodes the generator emits, over
    /// `struct seccomp_data`.
    fn eval(prog: &[SockFilter], nr: u32, arch: u32, args: [u64; 6]) -> u32 {
        let mut data = Vec::with_capacity(64);
        data.extend(nr.to_le_bytes());
        data.extend(arch.to_le_bytes());
        data.extend(0u64.to_le_bytes());
        for a in args {
            data.extend(a.to_le_bytes());
        }
        let mut a = 0u32;
        let mut pc = 0usize;
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                BPF_LD_W_ABS => {
                    let k = i.k as usize;
                    a = u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
                }
                BPF_JMP_JA => pc += i.k as usize,
                BPF_JMP_JEQ_K | BPF_JMP_JGE_K | BPF_JMP_JSET_K => {
                    let taken = match i.code {
                        BPF_JMP_JEQ_K => a == i.k,
                        BPF_JMP_JGE_K => a >= i.k,
                        _ => a & i.k != 0,
                    };
                    pc += usize::from(if taken { i.jt } else { i.jf });
                }
                BPF_RET_K => return i.k,
                c => panic!("unexpected opcode {c:#x}"),
            }
        }
    }

    const ALLOW: u32 = SECCOMP_RET_ALLOW;
    const DENY: u32 = SECCOMP_RET_ERRNO | EPERM;
    const NOTSUP: u32 = SECCOMP_RET_ERRNO | ENOTSUP;
    const KILL: u32 = SECCOMP_RET_KILL_THREAD;

    fn mode_at(i: usize, mode: u64) -> [u64; 6] {
        let mut args = [0xdead_beef; 6];
        args[i] = mode;
        args
    }

    /// Structural checks the kernel's verifier also does: every jump lands
    /// inside the program, and it ends in a `ret`.
    fn verify(prog: &[SockFilter]) {
        assert!(prog.len() < 4096);
        assert_eq!(prog.last().unwrap().code, BPF_RET_K);
        for (pc, i) in prog.iter().enumerate() {
            let reach = match i.code {
                BPF_JMP_JA => i.k as usize,
                BPF_JMP_JEQ_K | BPF_JMP_JGE_K | BPF_JMP_JSET_K => usize::from(i.jt.max(i.jf)),
                _ => continue,
            };
            assert!(
                pc + 1 + reach < prog.len(),
                "jump out of bounds at {pc}: {i:?}"
            );
        }
    }

    fn check_arch(prog: &[SockFilter], arch: Arch) {
        let audit = arch.audit_arch();
        let t = arch.table();
        for &(nr, arg) in t.chmods {
            let arg = arg as usize;
            assert_eq!(
                eval(prog, nr, audit, mode_at(arg, 0o4755)),
                DENY,
                "{arch:?} {nr} suid"
            );
            assert_eq!(
                eval(prog, nr, audit, mode_at(arg, 0o2755)),
                DENY,
                "{arch:?} {nr} sgid"
            );
            assert_eq!(eval(prog, nr, audit, mode_at(arg, 0o6000)), DENY);
            assert_eq!(
                eval(prog, nr, audit, mode_at(arg, 0o1777)),
                ALLOW,
                "{arch:?} {nr} sticky"
            );
            assert_eq!(eval(prog, nr, audit, mode_at(arg, 0o755)), ALLOW);
            // Only the low 32 bits of the mode are looked at, as libseccomp's
            // masked compare against a zero high mask.
            assert_eq!(
                eval(prog, nr, audit, mode_at(arg, (1 << 32) | 0o755)),
                ALLOW
            );
            // The other arguments do not matter.
            let mut args = [0o4755; 6];
            args[arg] = 0o644;
            assert_eq!(eval(prog, nr, audit, args), ALLOW);
        }
        for nr in t.xattrs {
            assert_eq!(eval(prog, nr, audit, [0; 6]), NOTSUP, "{arch:?} xattr {nr}");
        }
    }

    #[test]
    fn x86_64_host() {
        let arches = Arch::for_host("x86_64").unwrap();
        let prog = filter_for(arches).unwrap();
        verify(&prog);
        for a in [Arch::X86_64, Arch::X32, Arch::X86] {
            check_arch(&prog, a);
        }
        let x86_64 = Arch::X86_64.audit_arch();
        let i386 = Arch::X86.audit_arch();
        // read, write, open… are allowed everywhere.
        for nr in [0, 1, 2, 59, 435] {
            assert_eq!(eval(&prog, nr, x86_64, [0o4755; 6]), ALLOW);
            assert_eq!(
                eval(&prog, X32_SYSCALL_BIT | nr, x86_64, [0o4755; 6]),
                ALLOW
            );
        }
        // i386 `chmod` is 15; on x86_64 15 is rt_sigreturn.
        assert_eq!(eval(&prog, 15, i386, mode_at(1, 0o4755)), DENY);
        assert_eq!(eval(&prog, 15, x86_64, mode_at(1, 0o4755)), ALLOW);
        // x86_64 numbers are not x32 numbers and vice versa.
        assert_eq!(eval(&prog, 188, i386, [0; 6]), ALLOW);
        // Any other architecture is killed.
        for audit in [
            Arch::Aarch64.audit_arch(),
            Arch::Arm.audit_arch(),
            0xc000_00f3,
        ] {
            assert_eq!(eval(&prog, 0, audit, [0; 6]), KILL);
        }
    }

    #[test]
    fn aarch64_host() {
        let prog = filter_for(Arch::for_host("aarch64").unwrap()).unwrap();
        verify(&prog);
        check_arch(&prog, Arch::Aarch64);
        check_arch(&prog, Arch::Arm);
        let aarch64 = Arch::Aarch64.audit_arch();
        // There is no `chmod` on aarch64; 15 is something else there.
        assert_eq!(eval(&prog, 15, aarch64, mode_at(1, 0o4755)), ALLOW);
        assert_eq!(
            eval(&prog, 15, Arch::Arm.audit_arch(), mode_at(1, 0o4755)),
            DENY
        );
        assert_eq!(eval(&prog, 0, Arch::X86_64.audit_arch(), [0; 6]), KILL);
        assert_eq!(eval(&prog, 0, Arch::X86.audit_arch(), [0; 6]), KILL);
    }

    #[test]
    fn x86_64_without_x32_kills_x32_syscalls() {
        let prog = filter_for(&[Arch::X86_64]).unwrap();
        verify(&prog);
        check_arch(&prog, Arch::X86_64);
        let audit = Arch::X86_64.audit_arch();
        assert_eq!(eval(&prog, X32_SYSCALL_BIT, audit, [0; 6]), KILL);
        let prog = filter_for(&[Arch::X32]).unwrap();
        verify(&prog);
        check_arch(&prog, Arch::X32);
        assert_eq!(eval(&prog, 90, audit, mode_at(1, 0o755)), KILL);
    }

    #[test]
    fn hosts_and_errors() {
        assert_eq!(Arch::for_host("riscv64"), None);
        assert_eq!(filter_for(&[]), Err(FilterError::NoArch));
        // Order and duplicates do not matter.
        assert_eq!(
            filter_for(&[Arch::X32, Arch::X86, Arch::X86_64, Arch::X86]).unwrap(),
            filter_for(Arch::for_host("x86_64").unwrap()).unwrap()
        );
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        assert!(native_filter().is_ok());
    }

    /// The exact program for a single arch, against a hand-assembled listing.
    #[test]
    fn aarch64_only_listing() {
        let s = |code, k| SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let j = |code, k, jt, jf| SockFilter { code, jt, jf, k };
        // 0-2 arch dispatch, 3 load nr, 4-12 xattrs, 13-27 three chmod
        // rules, 28 end of rules, 29 allow, 30 eperm, 31 enotsup, 32 kill.
        let mut want = vec![
            s(BPF_LD_W_ABS, 4),
            j(BPF_JMP_JEQ_K, 0xc000_00b7, 1, 0),
            s(BPF_JMP_JA, 29),
            s(BPF_LD_W_ABS, 0),
        ];
        for (at, nr) in (4u8..).zip(5..=13) {
            want.push(j(BPF_JMP_JEQ_K, nr, 31 - at - 1, 0));
        }
        // fchmod (mode in arg 1), fchmodat and fchmodat2 (arg 2).
        for (at, (nr, arg)) in [13u8, 18, 23].into_iter().zip([(52, 1), (53, 2), (452, 2)]) {
            want.push(j(BPF_JMP_JEQ_K, nr, 0, 4));
            want.push(s(BPF_LD_W_ABS, 16 + 8 * arg));
            want.push(j(BPF_JMP_JSET_K, 0o4000, 30 - (at + 2) - 1, 0));
            want.push(j(BPF_JMP_JSET_K, 0o2000, 30 - (at + 3) - 1, 0));
            want.push(s(BPF_JMP_JA, u32::from(29 - (at + 4) - 1)));
        }
        want.extend([
            s(BPF_JMP_JA, 0),
            s(BPF_RET_K, 0x7fff_0000),
            s(BPF_RET_K, 0x0005_0001),
            s(BPF_RET_K, 0x0005_005f),
            s(BPF_RET_K, 0),
        ]);
        let got = filter_for(&[Arch::Aarch64]).unwrap();
        assert_eq!(got, want);
    }
}
