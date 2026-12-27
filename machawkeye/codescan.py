"""How does the code use a hardcoded path? (arm64 / arm64e, no disassembler needed)

A fixed path in a shared temp folder is only interesting if it is opened in a way that a planted link can
redirect. ``path_uses`` finds the code that loads each path, follows the register to the call that receives it
and reads the constant flags of that call::

    /tmp/a   open(O_WRONLY|O_CREAT|O_TRUNC)      write: a planted link redirects it
    /tmp/b   open(O_WRONLY|O_CREAT|O_NOFOLLOW)   nofollow: stops symlinks, but not a hard link
    /tmp/c   open(O_RDWR|O_CREAT|O_EXCL)         safe: fails if anything is already there

Verdict per path: "write" (at least one redirectable write), "limited" (only reads and nofollow opens), "safe"
(only exclusive creation and calls that do not follow links) or "unknown". "limited" and "safe" are given only
when *every* reference to the string is understood. Paths are followed into file URLs and internal functions.
Anything the analysis cannot follow (stored in memory, built with a format string, kept in a data table) leaves
"unknown", so a lead is never hidden by a guess.
"""
from __future__ import annotations

import re
import struct
import sys
from array import array
from bisect import bisect_left, bisect_right
from typing import Any, Dict, List, Optional, Tuple

LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB, LC_FUNCTION_STARTS = 0x19, 0x2, 0xB, 0x26
CPU_ARM64 = 0x0100000C
MAX_TEXT = 48_000_000
MAX_FUNC_WORDS = 60_000
MAX_FUNCS = 5000
MAX_DEPTH = 3          # how many internal functions a path is followed into

O_FLAGS = ((0x0008, "O_APPEND"), (0x0200, "O_CREAT"), (0x0400, "O_TRUNC"), (0x0800, "O_EXCL"),
           (0x0100, "O_NOFOLLOW"), (0x20000000, "O_NOFOLLOW_ANY"), (0x100000, "O_DIRECTORY"),
           (0x200000, "O_SYMLINK"))
O_CREAT, O_EXCL, O_NOFOLLOW, O_NOFOLLOW_ANY = 0x200, 0x800, 0x100, 0x20000000
O_DIRECTORY, O_SYMLINK = 0x100000, 0x200000

# call -> (argument holding the path, argument holding the flags)
OPENERS = {"_open": (0, 1), "_open$NOCANCEL": (0, 1), "_open_dprotected_np": (0, 1), "_openat": (1, 2),
           "_openat$NOCANCEL": (1, 2), "_openat_dprotected_np": (1, 2), "_guarded_open_np": (0, 3)}
FOPENERS = {"_fopen": (0, 1), "_fopen$DARWIN_EXTSN": (0, 1), "_freopen": (0, 1)}
# call -> {argument: what happens to the path}
CALLS = {
    "_creat": {0: "write"}, "_truncate": {0: "write"}, "_chmod": {0: "write"}, "_chown": {0: "write"},
    "_chflags": {0: "write"}, "_copyfile": {0: "read", 1: "write"}, "_opendir": {0: "read"},
    "_mkdir": {0: "mkdir"}, "_mkdirat": {1: "mkdir"}, "_mkpath_np": {0: "mkdir"},
    "_access": {0: "passive"}, "_faccessat": {1: "passive"}, "_stat": {0: "passive"}, "_lstat": {0: "passive"},
    "_stat$INODE64": {0: "passive"}, "_lstat$INODE64": {0: "passive"}, "_readlink": {0: "passive"},
    "_unlink": {0: "delete"}, "_unlinkat": {1: "delete"}, "_rmdir": {0: "delete"}, "_remove": {0: "delete"},
    "_strcmp": {0: "passive", 1: "passive"}, "_strncmp": {0: "passive", 1: "passive"}, "_strlen": {0: "passive"},
    "_strcasecmp": {0: "passive", 1: "passive"}, "_CFEqual": {0: "passive", 1: "passive"},
}
# selector -> what happens to its first argument (x2), a path or a file URL
SELECTORS = {sel: kind for kind, sels in {
    "passive": """fileExistsAtPath: fileExistsAtPath:isDirectory: isReadableFileAtPath: isWritableFileAtPath:
        isExecutableFileAtPath: isDeletableFileAtPath: attributesOfItemAtPath:error: isEqualToString: isEqual:
        hasPrefix: hasSuffix:""",
    "delete": "removeItemAtPath:error: removeItemAtURL:error:",
    "read": """dictionaryWithContentsOfFile: initWithContentsOfFile: dataWithContentsOfFile: arrayWithContentsOfFile:
        contentsAtPath: fileHandleForReadingAtPath: dataWithContentsOfFile:options:error:
        stringWithContentsOfFile:encoding:error: contentsOfDirectoryAtPath:error: subpathsAtPath: enumeratorAtPath:
        inputStreamWithFileAtPath: dictionaryWithContentsOfURL: dictionaryWithContentsOfURL:error:
        initWithContentsOfURL: initWithContentsOfURL:error: dataWithContentsOfURL:
        dataWithContentsOfURL:options:error: fileHandleForReadingFromURL:error:
        contentsOfDirectoryAtURL:includingPropertiesForKeys:options:error:""",
    "write": """writeToFile:atomically: writeToFile:options:error: writeToFile:atomically:encoding:error:
        createFileAtPath:contents:attributes: fileHandleForWritingAtPath: fileHandleForUpdatingAtPath:
        outputStreamToFileAtPath:append: writeToURL:atomically: writeToURL:options:error: writeToURL:error:
        writeToURL:atomically:encoding:error: fileHandleForWritingToURL:error: setAttributes:ofItemAtPath:error:""",
    "mkdir": """createDirectoryAtPath:withIntermediateDirectories:attributes:error:
        createDirectoryAtURL:withIntermediateDirectories:attributes:error:""",
}.items() for sel in sels.split()}
SELECTOR_ARG = {"setAttributes:ofItemAtPath:error:": 3}
# calls that return the same path (or a string / URL object for it): name -> argument
SAME_PATH = {"_objc_retain": 0, "_objc_autorelease": 0, "_objc_retainAutorelease": 0, "_CFRetain": 0,
             "_objc_autoreleaseReturnValue": 0, "_objc_retainAutoreleaseReturnValue": 0,
             "_objc_retainAutoreleasedReturnValue": 0, "_objc_claimAutoreleasedReturnValue": 0,
             "_objc_unsafeClaimAutoreleasedReturnValue": 0,
             "-fileURLWithPath:": 2, "-fileURLWithPath:isDirectory:": 2, "-initFileURLWithPath:": 2,
             "-initFileURLWithPath:isDirectory:": 2, "-stringWithUTF8String:": 2, "-initWithUTF8String:": 2,
             "-path": 0, "-UTF8String": 0, "-fileSystemRepresentation": 0, "-copy": 0, "_strdup": 0}
FORGET = ("_objc_release", "_CFRelease", "_free")
# selectors that only look at the string they are sent to
LOOKS = {"length", "hash", "isEqualToString:", "isEqual:", "hasPrefix:", "hasSuffix:"}
ARITY = {"___error": 0, "_getpid": 0, "_geteuid": 0, "_getuid": 0, "_time": 1}  # more registers are leftovers
RETAIN_REG = re.compile(r"_objc_(retain|release)_x(\d+)$")
CXX_OPEN = re.compile(r"__ZNSt3__1\d+basic_(filebuf|[io]?fstream)I.*4openEPKcj$")
GATE_CALLS = re.compile(r"_os_variant_|_csr_check|.*(internalbuild|isinternal|appleinternal|has_?internal)", re.I)
GATE_STRINGS = (b"__OSINSTALL_ENVIRONMENT",)
# longest first: a path is cut at the first root that matches
SHARED_ROOTS = ("/private/var/tmp/", "/private/tmp/", "/var/tmp/", "/tmp/", "/Users/Shared/")


def is_fixed_shared_path(path: str) -> bool:
    """A constant path below a folder every user can write to (not the folder itself, nor a template)."""
    return (path.startswith(SHARED_ROOTS) and "XXX" not in path and "%" not in path
            and path.rstrip("/") + "/" not in SHARED_ROOTS)


# --------------------------------------------------------------------------
# Image layout
# --------------------------------------------------------------------------
class _Image:
    def __init__(self, buf, base: int):
        self.buf, self.base = buf, base
        self.sects: Dict[str, Tuple[int, int, int, int, int]] = {}  # name -> addr, size, off, reserved1, reserved2
        self.text_base = 0
        self.symtab = self.dysymtab = self.fstarts = None
        ncmds, size = struct.unpack_from("<II", buf, base + 16)
        p, end = base + 32, base + 32 + size
        for _ in range(min(ncmds, 10000)):
            if p + 8 > end:
                break
            cmd, csize = struct.unpack_from("<II", buf, p)
            if csize < 8:
                break
            if cmd == LC_SEGMENT_64:
                name, va = struct.unpack_from("<16sQ", buf, p + 8)
                nsects = struct.unpack_from("<I", buf, p + 64)[0]
                if name.rstrip(b"\0") == b"__TEXT":
                    self.text_base = va
                for j in range(min(nsects, 512)):
                    s, g, addr, sz, off = struct.unpack_from("<16s16sQQI", buf, p + 72 + j * 80)
                    r1, r2 = struct.unpack_from("<II", buf, p + 72 + j * 80 + 68)
                    self.sects["%s,%s" % (g.rstrip(b"\0").decode("latin-1"), s.rstrip(b"\0").decode("latin-1"))] = (
                        addr, sz, off, r1, r2)
            elif cmd == LC_SYMTAB:
                self.symtab = struct.unpack_from("<IIII", buf, p + 8)
            elif cmd == LC_DYSYMTAB:
                self.dysymtab = struct.unpack_from("<II", buf, p + 56)  # indirectsymoff, nindirectsyms
            elif cmd == LC_FUNCTION_STARTS:
                self.fstarts = struct.unpack_from("<II", buf, p + 8)
            p += csize

    def data(self, name: str) -> bytes:
        s = self.sects.get(name)
        return bytes(self.buf[self.base + s[2]:self.base + s[2] + s[1]]) if s and s[2] else b""

    def cstr_at(self, addr: int) -> Optional[bytes]:
        for name, (a, size, off, _r1, _r2) in self.sects.items():
            if name.startswith("__TEXT,") and off and a <= addr < a + size:
                raw = bytes(self.buf[self.base + off + addr - a:self.base + off + min(addr - a + 512, size)])
                return raw.split(b"\0", 1)[0]
        return None

    def pointer_at(self, addr: int) -> Optional[int]:
        """Target of a data pointer. Chained fixups keep the image offset in the low 32 bits."""
        for name, (a, size, off, _r1, _r2) in self.sects.items():
            if not name.startswith("__TEXT,") and off and a <= addr <= a + size - 8:
                low = struct.unpack_from("<I", self.buf, self.base + off + addr - a)[0]
                return self.text_base + ((low - self.text_base) & 0xFFFFFFFF)
        return None

    def functions(self, lo: int, hi: int) -> List[int]:
        if not self.fstarts:
            return []
        off, size = self.fstarts
        raw = bytes(self.buf[self.base + off:self.base + off + size])
        out, addr, val, shift = [], self.text_base, 0, 0
        for b in raw:
            val |= (b & 0x7F) << shift
            shift += 7
            if b & 0x80:
                continue
            if not val:
                break
            addr += val
            if lo <= addr < hi:
                out.append(addr)
            val = shift = 0
        return out

    def stubs(self) -> Dict[int, str]:
        """Stub address -> imported symbol, and objc stub address -> "-selector"."""
        out: Dict[int, str] = {}
        if self.symtab and self.dysymtab:
            symoff, nsyms, stroff, strsize = self.symtab
            ioff, icount = self.dysymtab
            for name in ("__TEXT,__stubs", "__TEXT,__auth_stubs"):
                if name not in self.sects:
                    continue
                addr, size, _off, first, stride = self.sects[name]
                for i in range(size // stride if stride else 0):
                    if first + i >= icount:
                        break
                    idx = struct.unpack_from("<I", self.buf, self.base + ioff + 4 * (first + i))[0]
                    if idx >= nsyms:  # local / absolute markers
                        continue
                    strx = struct.unpack_from("<I", self.buf, self.base + symoff + 16 * idx)[0]
                    if strx < strsize:
                        raw = bytes(self.buf[self.base + stroff + strx:self.base + stroff + strx + 256])
                        out[addr + i * stride] = raw.split(b"\0", 1)[0].decode("utf-8", "replace")
        if "__TEXT,__objc_stubs" in self.sects:
            addr, _size, _off, _r1, _r2 = self.sects["__TEXT,__objc_stubs"]
            words = _words(self.data("__TEXT,__objc_stubs"))
            for i in range(len(words) - 1):  # adrp x1, page; ldr x1, [x1, #off]
                ref = 0
                if words[i] & 0x9F00001F == 0x90000001 and words[i + 1] & 0xFFC003FF == 0xF9400021:
                    ref = _adr_target(words[i], addr + 4 * i) + ((words[i + 1] >> 10) & 0xFFF) * 8
                elif words[i] == 0xD503201F and words[i + 1] & 0xFF00001F == 0x58000001:  # nop; ldr x1, <literal>
                    ref = addr + 4 * i + 4 + (_sext((words[i + 1] >> 5) & 0x7FFFF, 19) << 2)
                if ref:
                    sel = self.pointer_at(ref)
                    text = self.cstr_at(sel) if sel else None
                    if text:
                        out[addr + 4 * i] = "-" + text.decode("utf-8", "replace")
        return out

    def selector_refs(self) -> Dict[int, int]:
        """Address of each selector reference -> address of its name (for code without objc stubs)."""
        out = {}
        for name, (addr, size, _off, _r1, _r2) in self.sects.items():
            if name.endswith(",__objc_selrefs"):
                for i, (low, _high) in enumerate(struct.iter_unpack("<II", self.data(name)[:size & ~7])):
                    out[addr + 8 * i] = self.text_base + ((low - self.text_base) & 0xFFFFFFFF)
        return out


def _words(data: bytes) -> array:
    a = array("I")
    a.frombytes(data[:len(data) & ~3])
    if sys.byteorder != "little":
        a.byteswap()
    return a


# --------------------------------------------------------------------------
# Instruction helpers
# --------------------------------------------------------------------------
def _sext(v: int, bits: int) -> int:
    return v - (1 << bits) if v >> (bits - 1) else v


def _adr_target(w: int, pc: int) -> int:
    imm = _sext(((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3, 21)
    return (pc & ~0xFFF) + (imm << 12) if w >> 31 else pc + imm


def _bitmask(w: int) -> Optional[int]:
    """Immediate of a logical instruction (``mov w1, #0x20000100`` can be encoded as an ORR)."""
    size = 64 if w >> 31 else 32
    n, immr, imms = (w >> 22) & 1, (w >> 16) & 0x3F, (w >> 10) & 0x3F
    length = ((n << 6) | (~imms & 0x3F)).bit_length() - 1
    if length < 1:
        return None
    esize = 1 << length
    s, r = imms & (esize - 1), immr & (esize - 1)
    if s == esize - 1 or esize > size:
        return None
    elem = (1 << (s + 1)) - 1
    elem = ((elem >> r) | (elem << (esize - r))) & ((1 << esize) - 1)
    out = 0
    for i in range(0, size, esize):
        out |= elem << i
    return out


def _offset(w: int) -> int:
    """Byte offset of a load or store with an unsigned immediate."""
    size = 4 if (w >> 26) & 1 and (w >> 23) & 1 else w >> 30
    return ((w >> 10) & 0xFFF) << size


def _branch(w: int, pc: int) -> Optional[Tuple[str, int]]:
    """(kind, target) for direct branches; kind is "b", "bl" or "cond"."""
    if w & 0x7C000000 == 0x14000000:
        return ("bl" if w >> 31 else "b"), pc + (_sext(w & 0x3FFFFFF, 26) << 2)
    if w & 0xFF000000 == 0x54000000 or w & 0x7E000000 == 0x34000000:  # b.cond, cbz/cbnz
        return "cond", pc + (_sext((w >> 5) & 0x7FFFF, 19) << 2)
    if w & 0x7E000000 == 0x36000000:  # tbz/tbnz
        return "cond", pc + (_sext((w >> 5) & 0x3FFF, 14) << 2)
    return None


# A register holds (constant, addresses of the instructions that loaded a tracked string)
Value = Tuple[int, frozenset]
State = Dict[Any, Value]
NOREFS: frozenset = frozenset()


class _Function:
    """Constant propagation over the basic blocks of one function."""

    def __init__(self, words, start: int, code: "_Code"):
        self.words, self.start, self.end, self.code = words, start, start + 4 * len(words), code
        self.tracked = code.tracked
        self.sites: Dict[int, int] = {}       # loading instruction (or -1 - argument) -> string address
        self.lost: set = set()                # loads whose value went somewhere we cannot follow
        self.used: set = set()
        self.calls: List[Tuple[int, str, int, State]] = []  # address, name, target, registers
        self.suspects: set = set()            # paths this function may load in a way we cannot confirm
        self.switch = False                   # has an indirect jump: some states may be incomplete
        self.record = False

    def run(self, args: Optional[State] = None) -> None:
        args = args or {}
        self.sites.update({-1 - r: v[0] for r, v in args.items() if v[1]})
        leaders, exits = {self.start}, {}
        for i, w in enumerate(self.words):
            pc = self.start + 4 * i
            br = _branch(w, pc)
            if br and br[0] != "bl":
                if self.start <= br[1] < self.end:
                    leaders.add(br[1])
                leaders.add(pc + 4)
                exits[pc] = br
            elif w & 0xFE000000 == 0xD6000000 and (w >> 21) & 3 != 1:  # br / ret (not blr)
                leaders.add(pc + 4)
                exits[pc] = ("ret" if (w >> 21) & 3 == 2 else "br", 0)
        self.switch = any(k == "br" for k, _ in exits.values())
        order = sorted(x for x in leaders if x < self.end)
        ends = dict(zip(order, order[1:] + [self.end]))
        succ = {}
        for b in order:
            last = ends[b] - 4
            kind, target = exits.get(last, ("", 0))
            nxt = [ends[b]] if kind in ("", "cond") and ends[b] < self.end else []
            if kind in ("b", "cond") and self.start <= target < self.end:
                nxt.append(target)
            succ[b] = nxt
        reached = {t for v in succ.values() for t in v}
        into: Dict[int, State] = {b: {} for b in order if b not in reached}
        into[self.start] = dict(args) if self.start not in reached else {}
        work = list(into)
        while work:
            b = work.pop()
            out = self._block(b, ends[b], dict(into[b]))
            for t in succ[b]:
                new = out if t not in into else _meet(into[t], out)
                if t not in into or new != into[t]:
                    into[t] = dict(new)
                    work.append(t)
        self.record = True
        for b in order:
            if b in into:
                self._block(b, ends[b], dict(into[b]))

    def _block(self, pc: int, end: int, st: State) -> State:
        while pc < end:
            self._step(self.words[(pc - self.start) >> 2], pc, st)
            pc += 4
        return st

    def _set(self, st: State, reg: int, value: Optional[int], pc: int, refs=NOREFS) -> None:
        if reg == 31:
            return
        if value is None:
            st.pop(reg, None)
            return
        if value in self.tracked:
            if not refs:
                refs = frozenset((pc,))
                self.sites[pc] = value
        else:
            refs = NOREFS
        if value in self.code.gates:
            st["gate"] = (1, NOREFS)
        st[reg] = (value, refs)

    def _lose(self, st: State, *regs: int) -> None:
        if self.record:
            for r in regs:
                if r in st:
                    self.lost |= st[r][1]

    def _call(self, st: State, pc: int, name: str, target: int = 0) -> None:
        if name == "_objc_msgSend" and 1 in st:
            name = "-" + self.code.selectors.get(st[1][0], "?")
        keep, reg = None, RETAIN_REG.match(name)
        if reg:
            keep = st.get(int(reg.group(2))) if reg.group(1) == "retain" else None
        elif name in SAME_PATH:
            keep = st.get(SAME_PATH[name])
        elif self.record and name not in FORGET:
            for r in range(ARITY.get(name, 8), 8):
                st.pop(r, None)
            for r in range(8):
                if r in st:
                    self.used |= st[r][1]
            self.calls.append((pc, name, target, dict(st)))
        for r in list(range(18)) + [30]:
            st.pop(r, None)
        if keep and keep[1]:
            st[0] = keep
        if GATE_CALLS.match(name):
            st["gate"] = (1, NOREFS)

    def _step(self, w: int, pc: int, st: State) -> None:
        rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
        if w & 0x1F000000 == 0x10000000:  # adr / adrp
            self._set(st, rd, _adr_target(w, pc), pc)
        elif w & 0x7F800000 in (0x11000000, 0x51000000):  # add / sub immediate
            imm = ((w >> 10) & 0xFFF) << (12 if (w >> 22) & 1 else 0)
            src = st.get(rn) if rn != 31 else None
            if src is None:
                if rn != 31 and w >> 31 and not (w >> 30) & 1:
                    # may be the second half of a reference whose first half was lost
                    self.suspects |= self.code.lows.get(imm, set())
                self._set(st, rd, None, pc)
            else:
                self._lose(st, rn) if imm else None
                self._set(st, rd, src[0] + (-imm if (w >> 30) & 1 else imm), pc, src[1] if not imm else NOREFS)
        elif w & 0x1F800000 == 0x12800000:  # movn / movz / movk
            opc, hw = (w >> 29) & 3, ((w >> 21) & 3) * 16
            imm, mask = ((w >> 5) & 0xFFFF) << hw, 0xFFFFFFFFFFFFFFFF if w >> 31 else 0xFFFFFFFF
            if opc == 0:
                self._set(st, rd, ~imm & mask, pc)
            elif opc == 2:
                self._set(st, rd, imm, pc)
            else:
                old = st.get(rd)
                self._set(st, rd, None if old is None else old[0] & ~(0xFFFF << hw) & mask | imm, pc)
        elif w & 0x7F800000 == 0x32000000 and rn == 31:  # mov (bitmask immediate)
            self._set(st, rd, _bitmask(w), pc)
        elif w & 0x7FE0FFE0 == 0x2A0003E0:  # mov (register)
            src = (0, NOREFS) if rm == 31 else st.get(rm)
            self._set(st, rd, src[0] if src else None, pc, src[1] if src else NOREFS)
        elif w & 0x0A000000 == 0x08000000:  # loads and stores
            self._memory(w, pc, st, rd, rn)
        elif w & 0x1C000000 == 0x14000000:  # branches, exceptions, system
            self._control(w, pc, st)
        elif w & 0x0E000000 != 0x0E000000:  # other integer data processing
            regs = (rn, rm) if w & 0x0E000000 == 0x0A000000 else (rn,)
            self._lose(st, *regs)
            if (w >> 10) & 31 != 31 and w & 0x1F000000 == 0x1B000000:
                self._lose(st, (w >> 10) & 31)
            self._set(st, rd, None, pc)
        elif (w & 0x5F20FC00 == 0x1E200000 and (w >> 16) & 7 in (0, 1, 4, 5, 6)) or w & 0xBFE0D400 == 0x0E001400:
            st.pop(rd, None)  # fcvt* / fmov / umov / smov: vector register to integer register

    def _memory(self, w: int, pc: int, st: State, rt: int, rn: int) -> None:
        vector, pair = (w >> 26) & 1, w & 0x3A000000 == 0x28000000
        exclusive = w & 0x3F000000 == 0x08000000
        load = bool((w >> 22) & 1 if pair or exclusive else (w >> 22) & 3)
        known = None  # selector references: ldr x, [known address] or ldr x, <literal>
        if w & 0xFFC00000 == 0xF9400000 and rn in st:
            known = self.code.pointers.get(st[rn][0] + ((w >> 10) & 0xFFF) * 8)
        elif w & 0xFF000000 == 0x58000000:
            known = self.code.pointers.get(pc + (_sext((w >> 5) & 0x7FFFF, 19) << 2))
        if known:
            st[rt] = (known, NOREFS)
            return
        if w & 0x3B000000 == 0x18000000:  # other literal loads have no base register
            if not vector:
                st.pop(rt, None)
            return
        if w & 0x3B000000 == 0x39000000 and rn in st:  # reads the text itself: an inlined copy or comparison
            self.suspects |= self.code.paths_at(st[rn][0] + _offset(w))
        rt2 = (w >> 10) & 31
        if not vector:
            regs = (rt, rt2) if pair else (rt,)
            if load:
                for r in regs:
                    st.pop(r, None)
            else:
                self._lose(st, *regs)
        if w & 0x3B200000 == 0x38200000:  # register offset, atomics, authenticated loads
            self._lose(st, (w >> 16) & 31)
            if w & 0xC00 != 0x800 and not vector:
                st.pop(rt, None)
        if exclusive:
            st.pop((w >> 16) & 31, None)
        writeback = (w >> 23) & 1 if pair or w & 0x3E000000 == 0x0C000000 else w & 0x3B200400 == 0x38000400
        self._lose(st, rn)
        if writeback:
            st.pop(rn, None)

    def _control(self, w: int, pc: int, st: State) -> None:
        br = _branch(w, pc)
        if br and br[0] == "cond":
            return
        if br and (br[0] == "bl" or not self.start <= br[1] < self.end):  # call or tail call
            self._call(st, pc, self.code.names.get(br[1], "sub_%x" % br[1]), br[1])
        elif w & 0xFFF00000 == 0xD5300000:  # mrs
            st.pop(w & 31, None)
        elif w & 0xFE000000 == 0xD6000000:
            if (w >> 21) & 3 == 2:  # ret
                self._lose(st, 0)
            else:
                self._call(st, pc, "(indirect call)")


def _meet(a: State, b: State) -> State:
    return {r: (v[0], v[1] | b[r][1]) for r, v in a.items() if r in b and b[r][0] == v[0]}


# --------------------------------------------------------------------------
# Meaning of each call
# --------------------------------------------------------------------------
def flag_names(flags: int) -> str:
    access = {0: "O_RDONLY", 1: "O_WRONLY", 2: "O_RDWR"}.get(flags & 3, "?")
    return "|".join([access] + [n for bit, n in O_FLAGS if flags & bit])


def _nested(path: str) -> bool:
    """True if a folder of the path sits inside the shared one: O_NOFOLLOW does not protect that part."""
    for root in SHARED_ROOTS:
        if path.startswith(root):
            return "/" in path[len(root):].rstrip("/")
    return True


def classify(img: _Image, name: str, arg: int, st: State, path: str) -> Tuple[str, str]:
    """(kind, text) for one call that receives ``path`` in argument ``arg``."""
    if name in OPENERS and OPENERS[name][0] == arg:
        flags = st.get(OPENERS[name][1])
        call = name.strip("_").split("$")[0]
        if flags is None:
            return "unknown", "%s(flags not constant)" % call
        f = flags[0] & 0xFFFFFFFF
        text = "%s(%s)" % (call, flag_names(f))
        whole = bool(f & O_NOFOLLOW_ANY) or not _nested(path)  # the folders of the path are not redirectable
        if whole and f & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL:
            return "safe", text
        if f & O_DIRECTORY:  # an attacker may own that folder, and what happens inside it is out of sight
            return "unknown", text
        if not (f & 3 or f & O_CREAT):
            return "read", text
        return ("nofollow" if whole and f & (O_NOFOLLOW | O_NOFOLLOW_ANY | O_SYMLINK) else "write"), text
    if name in FOPENERS and FOPENERS[name][0] == arg:
        ptr = st.get(FOPENERS[name][1])
        mode = (img.cstr_at(ptr[0]) or b"").decode("latin-1") if ptr else ""
        text = 'fopen("%s")' % mode if mode else "fopen(mode not constant)"
        if not mode:
            return "unknown", text
        if "x" in mode and not _nested(path):
            return "safe", text
        return ("read" if mode[0] == "r" and "+" not in mode else "write"), text
    if arg == 1 and CXX_OPEN.match(name):
        mode = st[2][0] if 2 in st else None
        if mode is None:
            return "unknown", "fstream.open(mode not constant)"
        return ("write", "fstream.open(for writing)") if mode & 0x31 else ("read", "fstream.open(for reading)")
    kind = ""
    if name.startswith("-"):
        kind = SELECTORS.get(name[1:], "") if arg == SELECTOR_ARG.get(name[1:], 2) else ""
        kind = "passive" if arg == 0 and name[1:] in LOOKS else kind
    elif name in CALLS:
        kind = CALLS[name].get(arg, "")
    if kind == "delete":  # in a folder someone else owns, it could delete another file
        kind = "unknown" if _nested(path) else "passive"
    return kind or "unknown", name[1:] if name[0] in "_-" else name


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
class _Code:
    """The code of one image, with what is needed to follow the tracked paths through it."""

    def __init__(self, img: _Image, tracked: Dict[int, str], gates=frozenset()):
        self.img, self.tracked, self.gates = img, tracked, gates
        self.names, self.pointers = img.stubs(), img.selector_refs()
        self.selectors = {a: (img.cstr_at(a) or b"?").decode("utf-8", "replace") for a in self.pointers.values()}
        self.lo = img.sects["__TEXT,__text"][0]
        self.words = _words(img.data("__TEXT,__text"))
        self.funcs = img.functions(self.lo, self.lo + 4 * len(self.words))
        self.lows: Dict[int, set] = {}
        for a, p in tracked.items():
            self.lows.setdefault(a & 0xFFF, set()).add(p)
        self.text = [(a, a + len(p.encode("utf-8", "replace")) + 1, p) for a, p in tracked.items()]
        self.done: set = set()

    def paths_at(self, addr: int) -> set:
        return {p for lo, hi, p in self.text if lo <= addr < hi}

    def body(self, start: int):
        n = bisect_left(self.funcs, start)
        if n == len(self.funcs) or self.funcs[n] != start:
            return None
        end = self.funcs[n + 1] if n + 1 < len(self.funcs) else self.lo + 4 * len(self.words)
        return self.words[(start - self.lo) >> 2:(end - self.lo) >> 2]

    def loaders(self) -> Optional[List[int]]:
        """Functions that may load a tracked string; None if some code belongs to no known function."""
        pages = {x >> 12 for lo, hi, _p in self.text for x in (lo, hi - 1)}
        near = set()
        for i, w in enumerate(self.words):
            if w & 0x1F000000 == 0x10000000 and _adr_target(w, self.lo + 4 * i) >> 12 in pages:
                near.add(bisect_right(self.funcs, self.lo + 4 * i) - 1)
        if -1 in near:
            return None
        inside = {x & 0xFFF for lo, hi, _p in self.text for x in range(lo, hi)}
        out = []
        for start in sorted(self.funcs[n] for n in near):
            for i, w in enumerate(self.body(start)):
                if ((w & 0xFF800000 == 0x91000000 and (w >> 10) & 0xFFF in self.lows)
                        or (w & 0x9F000000 == 0x10000000 and _adr_target(w, start + 4 * i) in self.tracked)
                        or (w & 0x3B000000 == 0x39000000 and _offset(w) in inside)):
                    out.append(start)
                    break
        return out


def path_uses(buf, base: int, paths: List[str], longer: bool = True) -> Dict[str, Dict[str, Any]]:
    """{path: {"verdict": write|unknown|limited|safe, "uses": [...], "unresolved": n}} for one 64-bit arm slice.
    ``longer``: also distrust a path that appears inside a longer string."""
    img = _Image(buf, base)
    text = img.sects.get("__TEXT,__text")
    if not paths or not text or not 0 < text[1] <= MAX_TEXT:
        return {}
    tracked, gates = _find_strings(img, paths)
    if not tracked:
        return {}
    out = {p: {"verdict": "unknown", "uses": [], "unresolved": 0} for p in tracked.values()}
    for p in _data_references(img, tracked) + (_longer_strings(img, set(tracked.values()), set(paths))
                                               if longer else []):
        out[p]["unresolved"] += 1
    code = _Code(img, tracked, gates)
    loaders = code.loaders()
    if loaders is None or len(loaders) > MAX_FUNCS:
        for v in out.values():
            v["unresolved"] += 1
        loaders = (loaders or [])[:MAX_FUNCS]
    for start in loaders:
        _follow(code, start, {}, out)
    for v in out.values():
        kinds = {u["kind"] for u in v["uses"]}
        if "write" in kinds:
            v["verdict"] = "write"
        elif kinds and not v["unresolved"] and "unknown" not in kinds and "mkdir" not in kinds:
            v["verdict"] = "safe" if kinds <= {"safe", "passive"} else "limited"
    return out


def _follow(code: _Code, start: int, args: State, out: Dict[str, Dict[str, Any]], depth: int = 0) -> bool:
    """Add to ``out`` what one function does with the paths it loads (or, below the first level, receives)."""
    key = (start, frozenset(args.items()))
    if key in code.done:
        return True
    body = code.body(start)
    if body is None or depth > MAX_DEPTH:
        return False
    code.done.add(key)
    if len(body) > MAX_FUNC_WORDS:
        for v in out.values():
            v["unresolved"] += 1
        return True
    fn = _Function(body, start, code)
    fn.run(args)
    for pc, name, target, st in fn.calls:
        got = [r for r in range(8) if r in st and any(depth == 0 or s < 0 for s in st[r][1])]
        if not got:
            continue
        if name.startswith("sub_"):
            given = {r: (v[0], frozenset((-1 - r,)) if v[1] else NOREFS) for r, v in st.items()
                     if r == "gate" or r in range(8)}
            if "gate" in given:
                given["gate"] = (1, NOREFS)
            if _follow(code, target, given, out, depth + 1):
                continue
        for r in got:
            path = code.tracked[st[r][0]]
            kind, text = classify(code.img, name, r, st, path)
            use = {"kind": kind, "call": text, "at": "%#x" % pc}
            if "gate" in st:
                use["gated"] = True
            if use not in out[path]["uses"]:
                out[path]["uses"].append(use)
    for site, addr in fn.sites.items():
        if (depth == 0 or site < 0) and (fn.switch or site in fn.lost or site not in fn.used):
            out[code.tracked[addr]]["unresolved"] += 1
    for p in fn.suspects if depth == 0 else ():
        out[p]["unresolved"] += 1
    return True


GETENV = {"getenv", "secure_getenv"}


def env_uses(buf, base: int, names: List[str]) -> Dict[str, str]:
    """{name: "read" | "relayed" | "unknown" | "other"}: is each string really the name of a variable the code reads?

    "read": it reaches getenv(). "relayed": it is read and set again, usually for a child process. "other": every use is understood and none of them is a read. "unknown": the rest,
    such as a key looked up in a dictionary, which may be the environment."""
    out = {}
    for name, u in path_uses(buf, base, names, longer=False).items():
        calls = {x["call"] for x in u["uses"]}
        if calls & GETENV:
            out[name] = "relayed" if "setenv" in calls else "read"
        elif not calls or u["unresolved"] or any(c.startswith(("sub_", "(indirect")) or ":" in c for c in calls):
            out[name] = "unknown"
        else:
            out[name] = "other"
    return out


def calls_together(buf, base: int, first, second) -> str:
    """Do calls to a name in ``first`` and to one in ``second`` happen in the same function or in one it calls?

    "together" or "apart"; "" when the code cannot be read. Calls through pointers and blocks are not followed, so
    "apart" makes a link less likely but does not rule it out."""
    img = _Image(buf, base)
    text = img.sects.get("__TEXT,__text")
    if not text or not 0 < text[1] <= MAX_TEXT:
        return ""
    code = _Code(img, {})
    if not code.funcs:
        return ""
    wanted = {a: (n in first, n in second) for a, n in code.names.items() if n in first or n in second}
    own: Dict[int, set] = {}      # function -> which of the two groups it calls itself
    callees: Dict[int, set] = {}
    starts = set(code.funcs)
    for i, w in enumerate(code.words):
        if w & 0x7C000000 != 0x14000000:
            continue
        pc = code.lo + 4 * i
        target = _branch(w, pc)[1]
        hit = wanted.get(target)
        if hit is None and target not in starts:
            continue
        fn = code.funcs[max(bisect_right(code.funcs, pc) - 1, 0)]
        if hit:
            own.setdefault(fn, set()).update(k for k, yes in enumerate(hit) if yes)
        elif target != fn:
            callees.setdefault(fn, set()).add(target)
    for fn in set(own) | set(callees):
        seen = set(own.get(fn, ()))
        for c in callees.get(fn, ()):
            seen |= own.get(c, set())
        if len(seen) == 2:
            return "together"
    return "apart"


def _find_strings(img: _Image, paths: List[str]) -> Tuple[Dict[int, str], frozenset]:
    """Addresses of the whole C strings and of the CFString objects that wrap them."""
    if "__TEXT,__cstring" not in img.sects:
        return {}, frozenset()
    raw, addr = b"\0" + img.data("__TEXT,__cstring"), img.sects["__TEXT,__cstring"][0]

    def find(s: bytes) -> List[int]:
        res, i = [], raw.find(b"\0" + s + b"\0")
        while i >= 0:
            res.append(addr + i)
            i = raw.find(b"\0" + s + b"\0", i + 1)
        return res
    tracked = {a: p for p in paths for a in find(p.encode("utf-8", "replace"))}
    gates = {a for s in GATE_STRINGS for a in find(s)}
    low = {a & 0xFFFFFFFF: a for a in list(tracked) + list(gates)}
    for name, (caddr, size, _off, _r1, _r2) in img.sects.items():
        if name.endswith(",__cfstring"):
            data = img.data(name)
            for o in range(0, min(size, len(data)) - 31, 32):
                a = low.get(struct.unpack_from("<I", data, o + 16)[0])
                if a in tracked:
                    tracked[caddr + o] = tracked[a]
                elif a in gates:
                    gates.add(caddr + o)
    return tracked, frozenset(gates)


def _longer_strings(img: _Image, tracked: set, paths: set) -> List[str]:
    """Paths that also appear inside a longer string: a shell command, or a file inside that folder."""
    raw, out = img.data("__TEXT,__cstring"), []
    for p in sorted(tracked):
        key = p.encode("utf-8", "replace")
        i = raw.find(key)
        while i >= 0:
            start, end = raw.rfind(b"\0", 0, i) + 1, raw.find(b"\0", i)
            after = raw[i + len(key):end if end >= 0 else None]
            other_file = after[:1].isalnum() or after[:1] in (b".", b"_", b"-")  # /tmp/a inside /tmp/a.log
            inside = after[:1] == b"/" and len(after) > 1  # the path is a folder and something in it is used
            whole = raw[start:end if end >= 0 else None].decode("utf-8", "replace")
            if inside or (not other_file and whole not in paths):
                out.append(p)
                break
            i = raw.find(key, i + 1)
    return out


def _data_references(img: _Image, tracked: Dict[int, str]) -> List[str]:
    """Strings whose address is stored in a table: their use is out of sight."""
    out = []
    for name, (_a, _s, off, _r1, _r2) in img.sects.items():
        if name.startswith("__TEXT,") or not off:
            continue
        data = img.data(name)
        for a, p in tracked.items():
            key = struct.pack("<I", a & 0xFFFFFFFF)
            i = data.find(key)
            while i >= 0:
                if i % 8 == 0 and not (name.endswith(",__cfstring") and i % 32 == 16):
                    out.append(p)
                    break
                i = data.find(key, i + 1)
    return out
