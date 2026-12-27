#!/usr/bin/env python3
"""Counting proxy for one worker-protocol session (docs/m7-design.md §7, WP15).

Used as the `remote-program` of an `ssh-ng://localhost` store (the localhost
bypass runs it with `--stdio ...`):

    wireproxy.py LOG.json DAEMON [ARGS...]

It runs DAEMON ARGS with pipes, copies both directions unchanged, and parses
the client-to-daemon direction far enough to attribute every byte to an op:
the handshake, then each op code and its arguments, including the framed
dumps of AddToStore (7), AddToStoreNar (39) and AddMultipleToStore (44)
(`nix:src/libstore/remote-store.cc`, `nix:src/libstore/daemon.cc`). An op it
does not know ends the parse; later bytes are counted as "unparsed". At EOF
it appends one JSON object to LOG.json: per op, count and client bytes; per
AddToStore, name, method and bytes; and both directions' totals.

The daemon's replies are only counted (and the first 16 bytes read for its
protocol version). Bytes are forwarded as soon as they are read, so the
proxy adds copies but no round trips. The record is written by a forked
child, possibly after the client has exited: readers wait for it.
"""

import json
import os
import subprocess
import sys
import threading
import time

WORKER_MAGIC_1 = 0x6E697863

OPS = {
    1: "IsValidPath", 6: "QueryReferrers", 7: "AddToStore", 8: "AddTextToStore",
    9: "BuildPaths", 10: "EnsurePath", 11: "AddTempRoot", 12: "AddIndirectRoot",
    13: "SyncWithGC", 14: "FindRoots", 18: "QueryDeriver", 19: "SetOptions",
    20: "CollectGarbage", 21: "QuerySubstitutablePathInfo",
    22: "QueryDerivationOutputs", 23: "QueryAllValidPaths", 26: "QueryPathInfo",
    28: "QueryDerivationOutputNames", 29: "QueryPathFromHashPart",
    30: "QuerySubstitutablePathInfos", 31: "QueryValidPaths",
    32: "QuerySubstitutablePaths", 33: "QueryValidDerivers", 34: "OptimiseStore",
    35: "VerifyStore", 37: "AddSignatures", 38: "NarFromPath", 39: "AddToStoreNar",
    40: "QueryMissing", 41: "QueryDerivationOutputMap", 43: "QueryRealisation",
    44: "AddMultipleToStore", 46: "BuildPathsWithResults", 47: "AddPermRoot",
    49: "AddTempRoots",
}


class Eof(Exception):
    pass


class ClientStream:
    """The client's bytes: read, forwarded to the daemon at once, parsed."""

    def __init__(self, fd_in, fd_out):
        self.fd_in = fd_in
        self.fd_out = fd_out
        self.buf = bytearray()
        self.pos = 0
        self.total = 0  # bytes consumed by the parser

    def _fill(self, n):
        while len(self.buf) - self.pos < n:
            if self.pos > (1 << 20):
                del self.buf[: self.pos]
                self.pos = 0
            data = os.read(self.fd_in, 1 << 20)
            if not data:
                raise Eof()
            view = memoryview(data)
            while view:
                k = os.write(self.fd_out, view)
                view = view[k:]
            self.buf += data

    def take(self, n):
        self._fill(n)
        out = bytes(self.buf[self.pos : self.pos + n])
        self.pos += n
        self.total += n
        return out

    def skip(self, n):
        while n:
            self._fill(1)
            k = min(n, len(self.buf) - self.pos)
            self.pos += k
            self.total += k
            n -= k

    def u64(self):
        return int.from_bytes(self.take(8), "little")

    def string(self):
        n = self.u64()
        s = self.take(n)
        self.skip((8 - n % 8) % 8)
        return s.decode("utf-8", "replace")

    def strings(self):
        return [self.string() for _ in range(self.u64())]

    def framed(self):
        """A framed stream: (length, bytes)* then a zero length."""
        size = 0
        while True:
            n = self.u64()
            if n == 0:
                return size
            self.skip(n)
            size += n

    def drain(self):
        """Forwards everything left, unparsed. Returns the byte count."""
        n = len(self.buf) - self.pos
        while True:
            data = os.read(self.fd_in, 1 << 20)
            if not data:
                return n
            view = memoryview(data)
            while view:
                k = os.write(self.fd_out, view)
                view = view[k:]
            n += len(data)


def main():
    log_path, argv = sys.argv[1], sys.argv[2:]
    # Some clients SIGKILL the store process when they are done (`Pid`'s
    # default): the work happens in a child, which still sees EOF and
    # writes the log after its parent is killed.
    child = os.fork()
    if child:
        _, status = os.waitpid(child, 0)
        sys.exit(os.waitstatus_to_exitcode(status))
    t0 = time.monotonic()
    daemon = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    din, dout = daemon.stdin.fileno(), daemon.stdout.fileno()
    version = {}
    have_version = threading.Event()
    replies = [0]

    def daemon_to_client():
        head = bytearray()
        while True:
            data = os.read(dout, 1 << 20)
            if not data:
                break
            if len(head) < 16:
                head += data[: 16 - len(head)]
                if len(head) == 16:
                    version["daemon"] = int.from_bytes(head[8:16], "little")
                    have_version.set()
            view = memoryview(data)
            while view:
                k = os.write(1, view)
                view = view[k:]
            replies[0] += len(data)
        have_version.set()

    t = threading.Thread(target=daemon_to_client, daemon=True)
    t.start()

    s = ClientStream(0, din)
    ops = {}
    adds = []
    unparsed = 0
    note = None
    try:
        if s.u64() != WORKER_MAGIC_1:
            raise ValueError("not a worker-protocol client")
        client = s.u64()
        have_version.wait()
        proto = min(client, version.get("daemon", client))
        minor = proto & 0xFF
        if minor >= 38:
            s.strings()  # features
        if minor >= 14:
            if s.u64():
                s.u64()
        if minor >= 11:
            s.u64()
        while True:
            start = s.total
            op = s.u64()
            name = OPS.get(op, f"op{op}")
            if op in (1, 6, 10, 11, 12, 18, 22, 26, 28, 29, 33, 41, 43):
                s.string()
            elif op == 19:
                for _ in range(12):
                    s.u64()
                for _ in range(s.u64()):
                    s.string()
                    s.string()
            elif op == 7:
                nm, cam = s.string(), s.string()
                s.strings()
                s.u64()
                size = s.framed()
                adds.append({"name": nm, "method": cam, "bytes": size})
            elif op in (9, 46):
                s.strings()
                s.u64()
            elif op in (31,):
                s.strings()
                s.u64()
            elif op in (32, 40, 49):
                s.strings()
            elif op == 30:
                for _ in range(s.u64()):
                    s.string()
                    s.string()
            elif op == 39:
                path = s.string()
                s.string(); s.string()
                s.strings()
                s.u64(); s.u64(); s.u64()
                s.strings()
                ca = s.string()
                s.u64(); s.u64()
                size = s.framed()
                adds.append({"name": path.rsplit("/", 1)[-1][33:], "method": ca.rsplit(":", 1)[0], "bytes": size, "op": "AddToStoreNar"})
            elif op == 44:
                s.u64(); s.u64()
                s.framed()
            elif op == 47:
                s.string(); s.string()
            elif op in (13, 14, 23):
                pass
            else:
                note = f"stopped parsing at unknown op {op}"
                o = ops.setdefault(name, {"count": 0, "bytes": 0})
                o["count"] += 1
                o["bytes"] += s.total - start
                unparsed = s.drain()
                break
            o = ops.setdefault(name, {"count": 0, "bytes": 0})
            o["count"] += 1
            o["bytes"] += s.total - start
    except Eof:
        pass
    finally:
        try:
            daemon.stdin.close()
        except OSError:
            pass
        daemon.wait()
        t.join(timeout=5)
        rec = {
            "argv0": os.path.basename(argv[0]),
            "seconds": round(time.monotonic() - t0, 3),
            "client_bytes": s.total + unparsed,
            "daemon_bytes": replies[0],
            "unparsed_bytes": unparsed,
            "ops": ops,
            "adds": adds,
        }
        if note:
            rec["note"] = note
        with open(log_path, "a") as f:
            f.write(json.dumps(rec) + "\n")
    sys.exit(daemon.returncode or 0)


if __name__ == "__main__":
    main()
