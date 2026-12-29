# The nixpkgs differential sample (docs/m3-design.md §8 item 5b, the M3b
# exit criterion): small, fast, deterministic packages of the flake's
# pinned nixpkgs, built by the C++ daemon of the pin and by ekabuildd in
# their sandboxes on fresh relocated stores, with every input substituted
# from cache.nixos.org (`ekabuild-difftest --nixpkgs-sample`, flake app
# `difftest-nixpkgs`). Their output narHashes must be identical, except
# for `knownNonReproducible`, whose outputs differ between two builds by
# the C++ daemon itself.
#
# A package that is a runtime dependency of another package's inputs is
# substituted with them and cannot be built (reported as skipped), so the
# sample avoids libraries that common inputs depend on (expat, file, gnum4,
# libyaml, pkg-config and rhash were, with an earlier list); cjson, giflib,
# libtheora, lua5_4, lz4, popt, qrencode and sqlite are now inputs of other
# sampled packages and are skipped (they were built in the first run).
{
  nixpkgs,
  system ? builtins.currentSystem,
}:

let
  pkgs = import nixpkgs {
    inherit system;
    config = { };
    overlays = [ ];
  };
  inherit (pkgs) lib;

  packages = {
    inherit (pkgs)
      hello
      which
      jq
      tree
      bc
      ed
      indent
      units
      figlet
      cowsay
      sl
      lolcat
      dos2unix
      pv
      lzip
      lzop
      zip
      unzip
      cpio
      time
      less
      nano
      mg
      entr
      xxHash
      lz4
      cjson
      inih
      jansson
      oniguruma
      popt
      giflib
      libtheora
      tinycc
      cmatrix
      htop
      nasm
      lua5_4
      pigz
      pbzip2
      tmux
      dash
      mksh
      bmake
      yasm
      lua5_1
      jimtcl
      sqlite
      boxes
      colordiff
      cloc
      datamash
      gnuchess
      ninvaders
      moon-buggy
      dtach
      abduco
      screen
      iperf3
      nnn
      jo
      fzy
      rlwrap
      pixz
      lbzip2
      gifsicle
      qrencode
      astyle
      cscope
      re2c
      byacc
      hexedit
      ent
      pwgen
      apg
      stress
      psmisc
      lsof
      inotify-tools
      progress
      mbuffer
      pngcrush
      jshon
      # The 2026-12-28 extension (concern 99, toward the ~200 of the
      # design). C, autotools and plain make:
      a2ps
      aspell
      bsdgames
      cabextract
      dateutils
      diffstat
      discount
      dmidecode
      ethtool
      fio
      global
      gnugo
      html-tidy
      ioping
      ipcalc
      jpegoptim
      libev
      libsodium
      lowdown
      lynx
      mawk
      mtr
      nethack
      netcat-openbsd
      optipng
      p7zip
      par2cmdline
      patchutils
      quilt
      rcs
      sassc
      sharutils
      sysstat
      tcpdump
      tcsh
      universal-ctags
      vnstat
      w3m
      whois
      yash
      zsh
      # Sandbox-sensitive test suites (ptrace, LD_PRELOAD, namespaces,
      # loopback sockets, signals as pid 1) and container tools.
      strace
      ltrace
      fakeroot
      fakechroot
      libfaketime
      proot
      socat
      bubblewrap
      crun
      conmon
      slirp4netns
      fuse-overlayfs
      xdg-dbus-proxy
      daemontools
      runit
      tini
      dumb-init
      catatonit
      # CMake
      catch2
      cglm
      cmark
      cmocka
      glog
      libzip
      nlohmann_json
      pugixml
      spdlog
      taglib
      yaml-cpp
      # Meson
      dav1d
      fribidi
      graphene
      json-glib
      libepoxy
      libsigcxx
      libvarlink
      # Rust (vendored crates are fixed outputs, substituted)
      bottom
      dust
      eza
      fd
      fish
      hexyl
      hyperfine
      just
      ripgrep
      sd
      tokei
      zoxide
      # Go (vendored modules: fixed outputs)
      age
      direnv
      fzf
      lazygit
      miller
      shfmt
      # Zig
      ncdu
      # Perl scripts
      ack
      exiftool
      parallel
      rename
      stow
      # Node (npm dependencies: fixed outputs)
      markdownlint-cli
      prettier
      uglify-js
      ;
  }
  // lib.mapAttrs' (n: lib.nameValuePair "py-${n}") {
    inherit (pkgs.python3Packages)
      docopt
      humanize
      isort
      mccabe
      pycodestyle
      pyfiglet
      pyflakes
      sh
      sqlparse
      tabulate
      termcolor
      toolz
      ;
  }
  // lib.mapAttrs' (n: lib.nameValuePair "perl-${n}") {
    inherit (pkgs.perlPackages)
      JSON
      Moo
      PathTiny
      TextCSV
      TextTable
      TryTiny
      YAML
      ;
  }
  // lib.mapAttrs' (n: lib.nameValuePair "hs-${n}") {
    # Haskell, light: GHC itself is substituted.
    inherit (pkgs.haskellPackages) hscolour safe split;
  };
in
{
  inherit packages;

  # For `nix-instantiate --eval --json`: what to build, and what is known
  # not to reproduce (see the header).
  manifest = {
    names = builtins.attrNames packages;
    # Two builds by the C++ daemon differ (`--check-mismatches`), and
    # cache.nixos.org has a third narHash.
    knownNonReproducible = [ "moon-buggy" ];
  };
}
