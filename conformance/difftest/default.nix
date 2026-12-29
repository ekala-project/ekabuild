# Probe derivations for `ekabuild-difftest` (docs/m3-design.md §8 item 5).
#
# Evaluated with the pinned C++ `nix-instantiate` against each daemon's
# isolated store, so every path here is relative to that store. Plain
# `derivation`s only: no nixpkgs, no stdenv. Builders run a host `bash` with
# a host coreutils on `PATH`, outside the test store. Sandboxed runs
# (`ekabuild-difftest --sandbox`, M3b) bind the host's `/nix/store` and
# `/bin/sh` through `sandbox-paths` in both daemons, and add the
# `sandbox-*` probes, whose outputs capture what the builder sees.
#
# Returns:
#
# - `probes.<name>`: `{ drv, deterministic, expect, settings, compareLog }`:
#   - `drv`: the derivation built with `BuildPathsWithResults [drv^*]`;
#   - `deterministic`: compare output NAR hashes and sizes (otherwise only
#     paths, references and content addresses);
#   - `expect`: the `BuildResult` status the C++ daemon must give (a harness
#     self-check: a mismatch on the reference backend is a corpus bug);
#   - `settings`: `SetOptions` overrides for this probe (e.g. `timeout`);
#   - `compareLog`: compare the build log lines too.
# - `manifest`: `probes` without `drv`, for `nix-instantiate --eval --json`.
{
  # Absolute path of a bash; probe builders run `bash -c <script>`.
  shell,
  # Prefix of a coreutils (its `bin` goes on `PATH`).
  coreutils,
  system ? builtins.currentSystem,
  # Both daemons run with `sandbox = true`: add the sandbox probes.
  sandbox ? false,
  # Prefix of a util-linux with `bin/unshare` and `bin/mount`: adds the
  # `sandbox-nested-userns` probe (with `sandbox`).
  utilLinux ? null,
}:

let
  mk =
    {
      name,
      script,
      ...
    }@args:
    derivation (
      removeAttrs args [ "script" ]
      // {
        inherit name system;
        builder = shell;
        args = [
          "-euc"
          script
        ];
        PATH = "${coreutils}/bin";
      }
    );

  probe =
    {
      drv,
      deterministic ? true,
      expect ? "Built",
      settings ? { },
      compareLog ? false,
    }:
    {
      inherit
        drv
        deterministic
        expect
        settings
        compareLog
        ;
    };

  dep = mk {
    name = "difftest-dep";
    script = ''echo dependency > "$out"'';
  };

  fixedContents = "fixed output\n";

  # What a sandboxed builder sees. Every line must be the same for both
  # daemons (same host, same uid, same run directory).
  sandboxProbes = {
    # Identity, namespaces, the chroot's layout and `/etc`.
    sandbox-identity = probe {
      drv = mk {
        name = "difftest-sandbox-identity";
        # An input, for the store owner check (M7a WP5): the daemon user's
        # files appear as the overflow id (65534) to a build with its own
        # uid (upstream with build users, ekabuild with `subuid`), as the
        # sandbox uid otherwise (both daemons here run as one user).
        depFile = dep;
        script = ''
          {
            echo "store owner: $(stat -c '%u:%g' "$depFile")"
            echo "id: $(id -u) $(id -g) $(id -un) $(id -gn) [$(id -G)]"
            echo "uid_map: $(tr -s ' ' < /proc/self/uid_map)"
            echo "gid_map: $(tr -s ' ' < /proc/self/gid_map)"
            echo "setgroups: $(cat /proc/self/setgroups)"
            echo "hostname: $(cat /proc/sys/kernel/hostname)"
            echo "domainname: $(cat /proc/sys/kernel/domainname)"
            echo "pid: $$ ppid: $PPID"
            echo "pwd: $PWD top: $NIX_BUILD_TOP tmp: $TMPDIR home: $HOME"
            echo "umask: $(umask)"
            echo "/:"; ls -1A /
            echo "/dev:"; ls -1A /dev
            echo "/dev types:"; for f in /dev/*; do echo "$f $(stat -c %F "$f")"; done
            echo "/etc:"; ls -1A /etc
            echo "/etc/passwd:"; cat /etc/passwd
            echo "/etc/group:"; cat /etc/group
            echo "/etc/hosts:"; cat /etc/hosts
            echo "/build:"; ls -1A /build
            echo "modes:"; stat -c '%n %a %u:%g' / /build /tmp /etc /dev/shm /proc
            echo "store:"; stat -c '%a %u:%g' "$(dirname "$out")"
          } > "$out"
        '';
      };
    };

    # Concern 237: a builder (no `uid-range`) may create a nested user and
    # mount namespace and mount in it (bubblewrap, `unshare -rm`, a nested
    # sandboxed Nix). Upstream's Landlock has no filesystem rules, which
    # would forbid the mounts. Added only with `utilLinux`.
    sandbox-nested-userns = probe {
      drv = mk {
        name = "difftest-sandbox-nested-userns";
        script = ''
          {
            echo "outer: $(id -u)"
            ${utilLinux}/bin/unshare -rm ${shell} -c '
              PATH=${utilLinux}/bin:$PATH
              echo "inner: $(id -u)"
              echo "uid_map: $(tr -s " " < /proc/self/uid_map)"
              mount -t tmpfs none /tmp && echo x > /tmp/f && echo "tmpfs: $(cat /tmp/f)"
              mkdir -p a b && echo y > a/y && mount --bind a b && echo "bind: $(cat b/y)"
            ' 2>&1 || echo "unshare: failed ($?)"
            [[ -e /tmp/f ]] && echo "after: leaked" || echo "after: clean"
          } > "$out"
        '';
      };
    };

    # `/proc`: PID 1, capabilities, no-new-privs, seccomp, what else runs.
    # The PID count is globbed by the builder (PID 1) itself, before any
    # child exists: `$(ls -d /proc/[0-9]* | wc -l)` counted its own
    # pipeline, whose `wc` is forked after `ls` globs or not (3 or 4 on
    # either daemon, ~1 run in 40), so the probe compared a race.
    sandbox-proc = probe {
      drv = mk {
        name = "difftest-sandbox-proc";
        script = ''
          {
            while IFS= read -r l; do
              case $l in Cap*|NoNewPrivs*|Seccomp*) echo "$l" ;; esac
            done < /proc/self/status
            pids=(/proc/[0-9]*)
            echo "processes: ''${#pids[@]}"
            read -r -d "" pid1 < /proc/1/cmdline || true
            echo "pid 1: $pid1"
            echo "core limit: $(ulimit -c)"
            echo "personality: $(cat /proc/self/personality)"
            echo "mounts:"
            cut -d' ' -f5 /proc/self/mountinfo | while IFS= read -r m; do
              case $m in /nix/store/*) ;; *) echo "$m" ;; esac
            done | sort
          } > "$out"
        '';
      };
    };

    # A sandboxed (non-fixed-output) build: only `lo`, nothing reachable.
    sandbox-network = probe {
      drv = mk {
        name = "difftest-sandbox-network";
        script = ''
          {
            echo "interfaces:"; tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '
            # Only coreutils on PATH: bash's /dev/tcp, message without prefix.
            for to in 192.0.2.1/80 127.0.0.1/1; do
              e=$( (exec 3<>"/dev/tcp/$to") 2>&1 ) || true
              echo "$to: ''${e##*: }"
            done
          } > "$out"
        '';
      };
    };

    # A fixed-output build's network, by behaviour. The C++ daemon shares
    # the host's network namespace; ekabuildd gives the build its own,
    # connected by pasta (`fod-network`'s default since Decision 27's
    # validation on 2026-12-26: lo and one tap with the host's addresses
    # instead of every host interface), so interface lists differ by
    # design and are not compared. Compared: what a fetcher relies on.
    # `lo` is up and its closed ports refuse (the build's own loopback
    # under pasta, the host's otherwise), and the resolver named in
    # /etc/resolv.conf accepts TCP on port 53 (under pasta a loopback
    # resolver is replaced by pasta's forwarder to it). Inside a Nix build
    # sandbox there is neither a resolv.conf nor a route; both report
    # "none". Real fetches are compared by the nixpkgs FOD sample
    # (`nixpkgs-fod-sample.nix`).
    sandbox-fod-network = probe {
      drv = mk {
        name = "difftest-sandbox-fod-network";
        outputHashMode = "flat";
        outputHashAlgo = "sha256";
        outputHash = builtins.hashString "sha256" fixedContents;
        script = ''
          lo=no
          while IFS=: read -r i _; do [[ ''${i// /} == lo ]] && lo=yes; done < /proc/net/dev
          echo "lo: $lo"
          e=$( (exec 3<>/dev/tcp/127.0.0.1/1) 2>&1 ) || true
          echo "127.0.0.1/1: ''${e##*: }"
          ns=none
          if [[ -e /etc/resolv.conf ]]; then
            while read -r k v _; do
              [[ $k == nameserver && $ns == none ]] && ns=$v
            done < /etc/resolv.conf
          fi
          if [[ $ns == none ]]; then
            echo "resolver: none"
          elif (exec 3<>"/dev/tcp/$ns/53") 2>/dev/null; then
            echo "resolver: accepts tcp/53"
          else
            echo "resolver: refuses tcp/53"
          fi
          echo "/etc: $(ls -1A /etc | tr '\n' ' ')"
          echo "hostname: $(cat /proc/sys/kernel/hostname)"
          echo "fixed output" > "$out"
        '';
      };
      compareLog = true;
    };

    # The seccomp filter: setuid/setgid bits are refused.
    sandbox-seccomp = probe {
      drv = mk {
        name = "difftest-sandbox-seccomp";
        script = ''
          {
            touch f; mkdir d
            chmod u+s f 2>&1 || echo "suid: $?"
            chmod g+s f 2>&1 || echo "sgid: $?"
            chmod g+s d 2>&1 || echo "dir sgid: $?"
            chmod 1755 d && echo "sticky: ok"
            stat -c '%n %a' f d
          } > "$out"
        '';
      };
    };

    # `sandbox-build-dir` set by the (trusted) client.
    sandbox-build-dir = probe {
      drv = mk {
        name = "difftest-sandbox-build-dir";
        script = ''
          {
            echo "pwd: $PWD top: $NIX_BUILD_TOP tmp: $TMPDIR"
            echo "/:"; ls -1A /
          } > "$out"
        '';
      };
      settings.sandbox-build-dir = "/build-elsewhere";
    };
  };

  probes = {
    # One output, no references.
    trivial = probe {
      drv = mk {
        name = "difftest-trivial";
        script = ''echo hello > "$out"'';
      };
      compareLog = true;
    };

    # Three outputs; `dev` refers to `lib`, `out` to both.
    multiple-outputs = probe {
      drv = mk {
        name = "difftest-multiple-outputs";
        outputs = [
          "out"
          "dev"
          "lib"
        ];
        script = ''
          echo lib > "$lib"
          mkdir "$dev"
          echo "$lib" > "$dev/lib-path"
          mkdir "$out"
          echo "$dev $lib" > "$out/paths"
        '';
      };
    };

    # A reference to another derivation's output, which is built first.
    references = probe {
      drv = mk {
        name = "difftest-references";
        script = ''
          mkdir "$out"
          echo ${dep} > "$out/dep-path"
          cat ${dep} > "$out/dep-contents"
        '';
      };
    };

    # The output refers to itself.
    self-reference = probe {
      drv = mk {
        name = "difftest-self-reference";
        script = ''
          mkdir "$out"
          echo "$out" > "$out/self"
          ln -s "$out/self" "$out/link"
        '';
      };
    };

    # `__structuredAttrs`: only NIX_ATTRS_{JSON,SH}_FILE in the env; the
    # output holds the rendered `.attrs.json`, which must be byte-identical.
    structured-attrs = probe {
      drv = mk {
        name = "difftest-structured-attrs";
        __structuredAttrs = true;
        nested = {
          a = 1;
          b = [
            "x"
            true
            null
          ];
          c."with space" = "\"quoted\"\n\ttab";
        };
        float = 1.5;
        script = ''
          source "$NIX_ATTRS_SH_FILE"
          mkdir "''${outputs[out]}"
          cp "$NIX_ATTRS_JSON_FILE" "''${outputs[out]}/attrs.json"
          # `.attrs.sh` declares only strings, ints and bools (not `float`).
          echo "''${outputs[out]} ''${float-unset}" > "''${outputs[out]}/sh-view"
        '';
      };
    };

    # Fixed-output, flat SHA-256.
    fod = probe {
      drv = mk {
        name = "difftest-fod";
        outputHashMode = "flat";
        outputHashAlgo = "sha256";
        outputHash = builtins.hashString "sha256" fixedContents;
        script = ''echo "fixed output" > "$out"'';
      };
    };

    # Fixed-output with the wrong hash: `OutputRejected` (a `HashMismatch`
    # on the wire) with the SRI "hash mismatch" message.
    fod-mismatch = probe {
      drv = mk {
        name = "difftest-fod-mismatch";
        outputHashMode = "recursive";
        outputHashAlgo = "sha256";
        outputHash = builtins.hashString "sha256" "something else";
        script = ''echo not what was promised > "$out"'';
      };
      expect = "OutputRejected";
    };

    # Floating content-addressed, with a self-reference (masked hashing)
    # and a reference to an input-addressed dependency.
    ca-floating = probe {
      drv = mk {
        name = "difftest-ca-floating";
        __contentAddressed = true;
        outputHashMode = "recursive";
        outputHashAlgo = "sha256";
        script = ''
          mkdir "$out"
          echo "$out" > "$out/self"
          echo ${dep} > "$out/dep"
        '';
      };
    };

    # The builder exits 1 after logging: `PermanentFailure`, with the
    # "Last n log lines" tail in the message.
    failing = probe {
      drv = mk {
        name = "difftest-failing";
        script = ''
          echo "about to fail"
          echo "on stderr" >&2
          exit 1
        '';
      };
      expect = "PermanentFailure";
      compareLog = true;
    };

    # `timeout = 2`: killed, `TimedOut`, "timed out after 2 seconds".
    timeout = probe {
      drv = mk {
        name = "difftest-timeout";
        script = ''
          echo started
          sleep 60
          touch "$out"
        '';
      };
      deterministic = false;
      expect = "TimedOut";
      settings.timeout = "2";
    };

    # `max-silent-time = 2`: `TimedOut` with the silence message.
    max-silent-time = probe {
      drv = mk {
        name = "difftest-max-silent-time";
        script = ''
          echo started
          sleep 60
          touch "$out"
        '';
      };
      deterministic = false;
      expect = "TimedOut";
      settings.max-silent-time = "2";
    };

    # `allowedReferences = []`, but the output refers to `dep`.
    allowed-references = probe {
      drv = mk {
        name = "difftest-allowed-references";
        allowedReferences = [ ];
        script = ''echo ${dep} > "$out"'';
      };
      expect = "OutputRejected";
    };

    # `allowedReferences` naming the dependency: passes.
    allowed-references-ok = probe {
      drv = mk {
        name = "difftest-allowed-references-ok";
        allowedReferences = [ dep ];
        script = ''echo ${dep} > "$out"'';
      };
    };
  };
  sandboxProbes' =
    if utilLinux == null then removeAttrs sandboxProbes [ "sandbox-nested-userns" ] else sandboxProbes;
  allProbes = probes // (if sandbox then sandboxProbes' else { });
in
{
  probes = allProbes;
  manifest = builtins.mapAttrs (_: p: removeAttrs p [ "drv" ]) allProbes;
}
