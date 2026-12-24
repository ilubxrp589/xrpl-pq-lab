#!/usr/bin/env python3
"""wasm_asm.py: small WebAssembly modules for the code of escrows and contracts, written by hand (no toolchain).

A program is a list of calls of the host's functions, with bytes, numbers and places for answers as arguments. Each call's result
and what it wrote go into one report, in order; the program ends by giving the report to `set_data` (an escrow), or by keeping it
(a contract), so that the ledger holds every answer.
"""
import re
import struct


def leb(n):
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        if n == 0:
            return out + bytes([b])
        out += bytes([b | 0x80])


def sleb(n):
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        if (n == 0 and not b & 0x40) or (n == -1 and b & 0x40):
            return out + bytes([b])
        out += bytes([b | 0x80])


def vec(items):
    return leb(len(items)) + b"".join(items)


def section(n, body):
    return bytes([n]) + leb(len(body)) + body


I32, I64 = 0x7F, 0x7E


def declarations(lib):
    """Each host function's arguments and whether it answers, from the declarations in XRPLF's crate (xrpl-host-functions, lib.rs)."""
    text = re.sub(r"//.*", "", open(lib).read())
    out = {}
    for name, args, ret in re.findall(r'#\[wasm_name = "(\w+)"\]\s*fn \w+\(\s*&self,?([^)]*)\)\s*->\s*HostResult<([^;]*)>;', text):
        kinds = [a.split(":")[1].strip() for a in args.split(",") if ":" in a]
        out[name] = (["i64" if k == "i64" else "i32" if k in ("i32", "TraceDataType") else "out" if k.startswith("&mut") else "in" for k in kinds], ret != "()")
    return out


class Out:
    """A place of n bytes for an answer."""

    def __init__(self, n):
        self.n = n


class Raw:
    """A pointer and a length as they are."""

    def __init__(self, at, n):
        self.at, self.n = at, n


class Module:
    """Functions that each run a list of calls. Report at REPORT, constants from DATA."""
    REPORT, DATA = 0, 4096

    def __init__(self, host):
        self.host, self.imports, self.types, self.data, self.funcs = host, [], [], b"", []
        self.layout = []  # where each call's answer is in the report

    def type(self, params, results):
        t = b"\x60" + vec([bytes([p]) for p in params]) + vec([bytes([r]) for r in results])
        if t not in self.types:
            self.types.append(t)
        return self.types.index(t)

    def imported(self, name):
        kinds, answers = self.host[name]
        params = [p for k in kinds for p in ([I32, I32] if k in ("in", "out") else [I64] if k == "i64" else [I32])]
        entry = (name, self.type(params, [I32] if answers else []))
        if entry not in self.imports:
            self.imports.append(entry)
        return self.imports.index(entry)

    def put(self, b):
        at = self.data.find(b)
        if at < 0 or not b:
            at, self.data = len(self.data), self.data + b
        return self.DATA + at

    def call(self, name, args, at):
        """The code of one call whose report starts at `at`, and the report's length. The answer's bytes follow its number."""
        kinds, answers = self.host[name]
        n = self.imported(name)
        code, room = b"", at + 4
        assert len(kinds) == len(args), (name, kinds, args)
        for kind, a in zip(kinds, args):
            if kind == "i64":
                code += b"\x42" + sleb(a)
            elif kind == "i32":
                code += b"\x41" + sleb(a)
            else:
                if isinstance(a, Raw):
                    p, length = a.at, a.n
                elif kind == "out":
                    p, length, room = room, a.n, room + a.n
                else:
                    p, length = self.put(a), len(a)
                code += b"\x41" + sleb(p) + b"\x41" + sleb(length)
        code = b"\x41" + sleb(at) + code + b"\x10" + leb(n) + b"\x36\x02\x00" if answers else code + b"\x10" + leb(n)
        return code, room

    def program(self, name, calls, end):
        """`end(module, report length)` is the code after the calls: it leaves the function's answer on the stack."""
        code, at = b"", self.REPORT
        for c in calls:
            at = (at + 3) // 4 * 4
            self.layout.append((name, at, c[0], [a.hex() if isinstance(a, bytes) else a if isinstance(a, int) else f"<{a.n}>" for a in c[1:]]))
            more, at = self.call(c[0], c[1:], at)
            code += more
        self.funcs.append((name, code + end(self, at)))
        return at

    def build(self):
        answer = self.type([], [I32])
        count = len(self.imports)
        out = b"\0asm\x01\0\0\0" + section(1, vec(self.types))
        lib = b"host_lib"
        if self.imports:
            out += section(2, vec([leb(len(lib)) + lib + leb(len(n)) + n.encode() + b"\0" + leb(t) for n, t in self.imports]))
        out += section(3, vec([leb(answer) for _ in self.funcs])) + section(5, vec([b"\0" + leb(4)]))
        names = [leb(6) + b"memory" + b"\x02\0"] + [leb(len(n)) + n.encode() + b"\0" + leb(count + i) for i, (n, _) in enumerate(self.funcs)]
        out += section(7, vec(names)) + section(10, vec([leb(len(c) + 2) + b"\0" + c + b"\x0B" for _, c in self.funcs]))
        if self.data:
            out += section(11, vec([b"\0\x41" + sleb(self.DATA) + b"\x0B" + leb(len(self.data)) + self.data]))
        return out


def number(n):
    return b"\x41" + sleb(n)


def report_to_data(answer):
    """The end of an escrow's program: the report becomes the escrow's data."""
    def end(m, n):
        assert n <= 1024, n
        return number(m.REPORT) + number(n) + b"\x10" + leb(m.imported("set_data")) + b"\x1A" + number(answer)
    return end


def u32(n):
    return struct.pack("<I", n)


def u64(n):
    return struct.pack("<Q", n)


def path(*steps):
    return b"".join(struct.pack("<i", s) for s in steps)
