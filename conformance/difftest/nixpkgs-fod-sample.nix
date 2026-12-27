# The fixed-output part of the nixpkgs differential sample: Decision 27's
# validation of `fod-network = pasta` (concern 196). Real nixpkgs sources
# (`<pkg>.src`) and a few hand-made fixed-output derivations, fetched by the
# C++ daemon of the pin (host network) and by ekabuildd, each on a fresh
# relocated store with the fetchers' inputs substituted from
# cache.nixos.org, with the network (`ekabuild-difftest --nixpkgs-sample`
# with this file; see crates/ekabuild-difftest/src/nixpkgs.rs):
#
#   nix run .#difftest-nixpkgs -- --nixpkgs-sample conformance/difftest/nixpkgs-fod-sample.nix
#
# Outputs must have the same narHash (they are fixed, so a difference is a
# failure on one side), and failures must have the same status.
#
# `hashedMirrors = [ ]`: nixpkgs' fetchurl tries tarballs.nixos.org first,
# which has most of these, so every URL fetcher here goes to the upstream
# host itself (https, plain http, ftp, mirror:// redirects, GitHub/GitLab
# archives). The git fetchers cover https (smart and dumb http) and
# `git://`. The hand-made ones cover DNS over UDP and TCP, IPv4-only and
# IPv6-only connections, and two failure classes (a hash mismatch and an
# unresolvable host).
{
  nixpkgs,
  system ? builtins.currentSystem,
}:

let
  pkgs = import nixpkgs {
    inherit system;
    config.hashedMirrors = [ ];
    overlays = [ ];
  };
  inherit (pkgs) lib;

  srcs = lib.genAttrs [
    # https, upstream hosts and mirror:// redirects
    "hello"
    "which"
    "jq"
    "bc"
    "units"
    "lzop"
    "less"
    "entr"
    "pv"
    "dos2unix"
    "nasm"
    "byacc"
    "ent"
    "iperf3"
    "yasm"
    "bmake"
    "pbzip2"
    "gifsicle"
    "lua5_1"
    "duktape"
    "bzip2"
    "lzo"
    "mpfr"
    "ldns"
    "busybox"
    "tcpdump"
    "knot-dns"
    "bind"
    # plain http
    "dash"
    "mksh"
    "socat"
    # ftp
    "figlet"
    "zip"
    # mirror://sourceforge
    "pngcrush"
    "astyle"
    "unzip"
    # GitHub and GitLab archives (fetchzip)
    "cowsay"
    "tmux"
    "jo"
    "htop"
    "tree"
    "psmisc"
    # git: https (GitLab, pagure, suckless, kernel.org, SourceForge), git://
    "vpnc-scripts"
    "numad"
    "ubase"
    "iwd"
    "abook"
    "debugedit"
    "webdump"
    "atinout"
  ] (n: pkgs.${n}.src);

  helloHash = pkgs.hello.src.outputHash;
  helloUrl = "https://ftp.gnu.org/gnu/hello/hello-${pkgs.hello.version}.tar.gz";

  okFod =
    name: nativeBuildInputs: script:
    pkgs.runCommand name {
      inherit nativeBuildInputs;
      outputHashMode = "flat";
      outputHashAlgo = "sha256";
      outputHash = builtins.hashString "sha256" "ok\n";
    } (script + "\necho ok > $out\n");

  handMade = {
    fod-curl-ipv4 = pkgs.fetchurl {
      name = "hello-ipv4.tar.gz";
      url = helloUrl;
      outputHash = helloHash;
      outputHashAlgo = "sha256";
      curlOptsList = [ "-4" ];
    };
    fod-curl-ipv6 = pkgs.fetchurl {
      name = "hello-ipv6.tar.gz";
      url = helloUrl;
      outputHash = helloHash;
      outputHashAlgo = "sha256";
      curlOptsList = [ "-6" ];
    };
    fod-dns-udp = okFod "fod-dns-udp" [ pkgs.dig ] ''
      dig +short +time=5 +tries=3 A cache.nixos.org | grep -q .
      dig +short +time=5 +tries=3 AAAA cache.nixos.org | grep -q .
    '';
    fod-dns-tcp = okFod "fod-dns-tcp" [ pkgs.dig ] ''
      dig +tcp +short +time=5 +tries=3 A github.com | grep -q .
    '';
    fod-dns-getaddrinfo = okFod "fod-dns-getaddrinfo" [ pkgs.curl ] ''
      curl -sS --max-time 30 -o /dev/null http://cache.nixos.org/nix-cache-info
    '';
    # The network the builder sees goes to the build log only (pasta: lo
    # and one tap with the host's addresses; host: the host's interfaces).
    fod-network-view = okFod "fod-network-view" [ ] ''
      echo "interfaces: $(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | sort | tr '\n' ' ')"
      echo "routes: $(tail -n +2 /proc/net/route | wc -l) ipv4, $(wc -l < /proc/net/ipv6_route) ipv6"
      grep nameserver /etc/resolv.conf || true
    '';
    fod-hash-mismatch = pkgs.fetchurl {
      name = "hello-wrong-hash.tar.gz";
      url = helloUrl;
      hash = lib.fakeHash;
    };
    fod-nxdomain = pkgs.fetchurl {
      name = "hello-nxdomain.tar.gz";
      url = "https://no-such-host.invalid/hello.tar.gz";
      outputHash = helloHash;
      outputHashAlgo = "sha256";
    };
  };

  packages = srcs // handMade;
in
{
  inherit packages;
  manifest = {
    names = builtins.attrNames packages;
    knownNonReproducible = [ ];
  };
}
