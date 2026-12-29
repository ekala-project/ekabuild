//! Host-dependent setting defaults: `system`, `system-features` and
//! `extra-platforms` (`nix:src/libstore/globals.cc`
//! `getDefaultSystemFeatures`, `getDefaultExtraPlatforms`).

use std::collections::BTreeSet;

/// `nix-system` of this build (`NIX_LOCAL_SYSTEM`).
pub fn native_system() -> String {
    let arch = match std::env::consts::ARCH {
        "x86" => "i686",
        a => a,
    };
    format!("{arch}-{}", std::env::consts::OS)
}

/// `Settings::getDefaultSystemFeatures` (Linux): `nixos-test`, `benchmark`,
/// `big-parallel`, `uid-range`, and `kvm` if `/dev/kvm` is readable and
/// writable. `uid-range` is offered as upstream does; a build that needs it
/// fails unless `build-uid-broker = subuid` (concern 193), as upstream's
/// fails without `auto-allocate-uids`.
pub fn default_system_features() -> BTreeSet<String> {
    let mut f: BTreeSet<String> = ["nixos-test", "benchmark", "big-parallel"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    if cfg!(target_os = "linux") {
        f.insert("uid-range".to_owned());
        if rustix::fs::access(
            "/dev/kvm",
            rustix::fs::Access::READ_OK | rustix::fs::Access::WRITE_OK,
        )
        .is_ok()
        {
            f.insert("kvm".to_owned());
        }
    }
    f
}

/// `Settings::getDefaultExtraPlatforms` (Linux): `i686-linux` on
/// `x86_64-linux` outside WSL1, and `<level>-linux` for every x86-64
/// microarchitecture level the CPU supports (`computeLevels`,
/// `nix:src/libutil/compute-levels.cc`).
pub fn default_extra_platforms() -> BTreeSet<String> {
    let mut p = BTreeSet::new();
    if native_system() == "x86_64-linux" && !is_wsl1() {
        p.insert("i686-linux".to_owned());
    }
    if cfg!(target_os = "linux") {
        p.extend(cpu_levels().into_iter().map(|l| format!("{l}-linux")));
    }
    p
}

/// `Settings::isWSL1`: the kernel release ends with `-Microsoft`.
fn is_wsl1() -> bool {
    rustix::system::uname()
        .release()
        .to_bytes()
        .ends_with(b"-Microsoft")
}

/// The x86-64 psABI microarchitecture levels this CPU supports, as
/// libcpuid's `feature_level` (`x86_64-v1` … `x86_64-v4`); none elsewhere.
pub fn cpu_levels() -> Vec<&'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::is_x86_feature_detected as has;
        let v2 = has!("cmpxchg16b")
            && has!("popcnt")
            && has!("sse3")
            && has!("ssse3")
            && has!("sse4.1")
            && has!("sse4.2")
            && lahf_lm();
        let v3 = v2
            && has!("avx")
            && has!("avx2")
            && has!("bmi1")
            && has!("bmi2")
            && has!("f16c")
            && has!("fma")
            && has!("lzcnt")
            && has!("movbe")
            && has!("xsave");
        let v4 = v3
            && has!("avx512f")
            && has!("avx512bw")
            && has!("avx512cd")
            && has!("avx512dq")
            && has!("avx512vl");
        let mut l = vec!["x86_64-v1"];
        for (ok, name) in [(v2, "x86_64-v2"), (v3, "x86_64-v3"), (v4, "x86_64-v4")] {
            if ok {
                l.push(name);
            }
        }
        l
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Vec::new()
    }
}

/// LAHF/SAHF in 64-bit mode (CPUID 0x80000001 ECX bit 0), which
/// `is_x86_feature_detected!` does not cover: the `lahf_lm` flag of
/// `/proc/cpuinfo`, assumed present if that cannot be read.
#[cfg(target_arch = "x86_64")]
fn lahf_lm() -> bool {
    match std::fs::read_to_string("/proc/cpuinfo") {
        Ok(s) => s
            .lines()
            .find(|l| l.starts_with("flags"))
            .is_none_or(|l| l.split_whitespace().any(|f| f == "lahf_lm")),
        Err(_) => true,
    }
}

/// The host default of a list setting kept as text, for
/// `extra-<name>` appending to it as upstream (`extra-system-features =
/// kvm` adds to the defaults).
pub fn default_list(name: &str) -> Option<BTreeSet<String>> {
    match name {
        "system-features" => Some(default_system_features()),
        "extra-platforms" => Some(default_extra_platforms()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let f = default_system_features();
        assert!(f.contains("big-parallel"));
        #[cfg(target_os = "linux")]
        assert!(f.contains("uid-range"));
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let p = default_extra_platforms();
            assert!(p.contains("x86_64-v1-linux"), "{p:?}");
            // Levels are cumulative.
            let levels = cpu_levels();
            for (i, l) in levels.iter().enumerate() {
                assert_eq!(*l, format!("x86_64-v{}", i + 1));
            }
        }
    }
}
