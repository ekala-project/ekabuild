#!/usr/bin/env python3
"""Tree statistics for bench-eval-upload (docs/m7-design.md §7, WP15).

    trees.py TREE_A TREE_B > trees.json

For each tree: files, directories, symlinks, file bytes, and the exact NAR
size (`nix:src/libutil/archive.cc` framing). For the bump A -> B, what a
tree upload by root (`ekabuild-trees`, §7 item 5) would send, estimated
from a SHA-256 Merkle tree of the same shape as ekacas `directory.v1`:

- blobs: files of B whose content is not in A (count, bytes);
- full manifest: every entry of B, at name + 41 bytes (type, 32-byte
  digest, 8-byte size) per entry;
- DirRef manifest: only the directories of B whose digest is not one of
  A's (each listed in full), the rest referenced by digest.

With Python >= 3.14, the new blobs are also compressed as one zstd stream
(level 3), as a blob upload could be. Hashes are SHA-256, not BLAKE3: the counts are the same, only the digest
function differs.
"""

import hashlib
import json
import os
import stat
import sys

ENTRY_OVERHEAD = 41


def s(n):
    """Bytes of a NAR string of length n."""
    return 8 + n + (-n % 8)


class Tree:
    def __init__(self, root):
        self.files = self.dirs = self.symlinks = self.file_bytes = 0
        self.blobs = {}  # sha256 -> size
        self.paths = {}  # sha256 -> one path with that content
        self.dir_digests = {}  # digest -> (entries, manifest bytes)
        self.nar = s(len("nix-archive-1"))
        self.root = self.walk(root)

    def walk(self, path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            self.symlinks += 1
            t = os.readlink(os.fsencode(path))
            self.nar += s(1) + s(4) + s(7) + s(6) + s(len(t)) + s(1)
            return b"l" + hashlib.sha256(t).digest()
        if stat.S_ISREG(st.st_mode):
            self.files += 1
            self.file_bytes += st.st_size
            ex = bool(st.st_mode & 0o100)
            self.nar += s(1) + s(4) + s(7) + (s(10) + s(0) if ex else 0) + s(8) + s(st.st_size) + s(1)
            with open(path, "rb") as f:
                h = hashlib.file_digest(f, "sha256").digest()
            self.blobs[h] = st.st_size
            self.paths.setdefault(h, path)
            return (b"x" if ex else b"f") + h + st.st_size.to_bytes(8, "little")
        self.dirs += 1
        self.nar += s(1) + s(4) + s(9) + s(1)
        names = sorted(os.listdir(os.fsencode(path)))
        enc = hashlib.sha256()
        manifest = 0
        for n in names:
            self.nar += s(5) + s(1) + s(4) + s(len(n)) + s(4) + s(1)
            child = self.walk(os.path.join(os.fsencode(path), n))
            enc.update(len(n).to_bytes(2, "little") + n + child)
            manifest += len(n) + ENTRY_OVERHEAD
        d = enc.digest()
        self.dir_digests[d] = (len(names), manifest)
        return b"d" + d

    def summary(self):
        return {
            "files": self.files,
            "dirs": self.dirs,
            "symlinks": self.symlinks,
            "file_bytes": self.file_bytes,
            "nar_size": self.nar,
            "unique_blobs": len(self.blobs),
            "manifest_bytes": sum(m for _, m in self.dir_digests.values()),
        }


def main():
    a, b = Tree(sys.argv[1]), Tree(sys.argv[2])
    new_blobs = {h: n for h, n in b.blobs.items() if h not in a.blobs}
    new_dirs = {d: v for d, v in b.dir_digests.items() if d not in a.dir_digests}
    # The new blobs as one zstd stream (level 3), if this Python has it.
    try:
        from compression import zstd

        c = zstd.ZstdCompressor(level=3)
        zbytes = 0
        for h in new_blobs:
            with open(b.paths[h], "rb") as f:
                zbytes += len(c.compress(f.read()))
        zbytes += len(c.flush())
    except ImportError:
        zbytes = None
    out = {
        "a": a.summary(),
        "b": b.summary(),
        "bump": {
            "new_blobs": len(new_blobs),
            "new_blob_bytes": sum(new_blobs.values()),
            "new_blob_zstd_bytes": zbytes,
            "new_dirs": len(new_dirs),
            "dirref_manifest_bytes": sum(m for _, m in new_dirs.values()),
            "dirref_entries": sum(e for e, _ in new_dirs.values()),
        },
    }
    json.dump(out, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
