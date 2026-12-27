#!/usr/bin/env python3
"""Which source paths of an eval are verbatim parts of the nixpkgs tree?

    subtrees.py STORE_DIR TREE > subtrees.json

STORE_DIR is the physical store dir after an eval (e.g. the bench's
`store-cpp/nix/store`), TREE the nixpkgs checkout it evaluated. Every
non-`.drv` entry of STORE_DIR is hashed like trees.py (SHA-256 Merkle of
the same shape as ekacas `directory.v1`, names excluded at the top) and
looked up among the files and directories of TREE. A match is a path a
`DirRef` ("this subtree of a tree the daemon has", docs/m7-design.md §7
item 5; research/iets-inspiration.md §4c) could name instead of uploading.

Sizes are file bytes (not NAR bytes). Prints the counts and bytes of
matched and unmatched paths, and the largest of each.
"""

import hashlib
import json
import os
import stat
import sys


def digest(path, index=None, rel=""):
    """The Merkle digest of path; with index, records every node by digest."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        d = b"l" + hashlib.sha256(os.readlink(path)).digest()
        size = 0
    elif stat.S_ISREG(st.st_mode):
        with open(path, "rb") as f:
            h = hashlib.file_digest(f, "sha256").digest()
        d = (b"x" if st.st_mode & 0o100 else b"f") + h
        size = st.st_size
    else:
        enc = hashlib.sha256()
        size = 0
        for n in sorted(os.listdir(path)):
            cd, cs = digest(os.path.join(path, n), index, rel + "/" + os.fsdecode(n))
            enc.update(len(n).to_bytes(2, "little") + n + cd)
            size += cs
        d = b"d" + enc.digest()
    if index is not None:
        index.setdefault(d, rel or "/")
    return d, size


def main():
    store, tree = os.fsencode(sys.argv[1]), os.fsencode(sys.argv[2])
    index = {}
    digest(tree, index)
    matched, unmatched = [], []
    for n in sorted(os.listdir(store)):
        if n.endswith(b".drv") or n.startswith(b".") or b"-" not in n:
            continue
        d, size = digest(os.path.join(store, n))
        name = os.fsdecode(n)[33:]
        entry = (size, name, index.get(d), d[:1] == b"d")
        (matched if d in index else unmatched).append(entry)
    out = {
        "matched": len(matched),
        "matched_bytes": sum(e[0] for e in matched),
        "matched_dirs": sum(1 for e in matched if e[3]),
        "unmatched": len(unmatched),
        "unmatched_bytes": sum(e[0] for e in unmatched),
        "largest_matched": [[n, r, s] for s, n, r, _ in sorted(matched, reverse=True)[:10]],
        "largest_unmatched": [[n, s] for s, n, _, _ in sorted(unmatched, reverse=True)[:10]],
    }
    json.dump(out, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
