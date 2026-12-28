"""Pure-Python Mach-O / code-signature parser.

No dependency on macOS frameworks: it works on any OS (handy to analyse
binaries pulled from IPSWs / other machines) and it is what the scanner uses
to extract everything security-relevant from a binary in one pass:

* fat / thin headers, architectures, file type, header flags (PIE...)
* load commands: dylibs (load/weak/reexport/upward/lazy), LC_RPATH,
  LC_DYLD_ENVIRONMENT, segments/sections (__RESTRICT), encryption, build info
* imported symbols (LC_SYMTAB undefined symbols + LC_DYLD_CHAINED_FIXUPS)
* embedded __info_plist / __launchd_plist (privileged helper tools)
* Objective-C selectors that look like NSXPC methods (``...withReply:``)
* interesting C strings (/tmp paths, shell invocations...)
* code signature: CodeDirectory (identifier, team id, flags, hardened runtime,
  exec-seg flags, platform), cdhashes, XML + DER entitlements, launch /
  library constraints, CMS certificate chain common names.
"""
from __future__ import annotations

import hashlib
import mmap
import os
import plistlib
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import codescan
from .knowledge import IMPORT_GROUPS

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM = 0xCEFAEDFE
MH_CIGAM_64 = 0xCFFAEDFE

MH_FILETYPES = {
    0x1: "object", 0x2: "execute", 0x3: "fvmlib", 0x4: "core", 0x5: "preload",
    0x6: "dylib", 0x7: "dylinker", 0x8: "bundle", 0x9: "dylib_stub",
    0xA: "dsym", 0xB: "kext_bundle", 0xC: "fileset",
}
MH_EXECUTE = 0x2
MH_DYLIB = 0x6
MH_BUNDLE = 0x8
MH_KEXT_BUNDLE = 0xB

MH_PIE = 0x200000
MH_ALLOW_STACK_EXECUTION = 0x20000
MH_NO_HEAP_EXECUTION = 0x1000000

CPU_ARCH_ABI64 = 0x01000000
CPU_TYPE_X86 = 7
CPU_TYPE_ARM = 12
CPU_TYPE_POWERPC = 18
CPU_NAMES = {
    CPU_TYPE_X86: "i386",
    CPU_TYPE_X86 | CPU_ARCH_ABI64: "x86_64",
    CPU_TYPE_ARM: "arm",
    CPU_TYPE_ARM | CPU_ARCH_ABI64: "arm64",
    CPU_TYPE_ARM | 0x02000000: "arm64_32",
    CPU_TYPE_POWERPC: "ppc",
    CPU_TYPE_POWERPC | CPU_ARCH_ABI64: "ppc64",
}

LC_REQ_DYLD = 0x80000000
LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_DYLINKER = 0xE
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_RPATH = 0x1C | LC_REQ_DYLD
LC_CODE_SIGNATURE = 0x1D
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 0x20
LC_ENCRYPTION_INFO = 0x21
LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD
LC_VERSION_MIN_MACOSX = 0x24
LC_DYLD_ENVIRONMENT = 0x27
LC_MAIN = 0x28 | LC_REQ_DYLD
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32
LC_DYLD_CHAINED_FIXUPS = 0x34 | LC_REQ_DYLD

DYLIB_COMMANDS = {
    LC_LOAD_DYLIB: "load",
    LC_LOAD_WEAK_DYLIB: "weak",
    LC_REEXPORT_DYLIB: "reexport",
    LC_LOAD_UPWARD_DYLIB: "upward",
    LC_LAZY_LOAD_DYLIB: "lazy",
}

PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS",
             6: "macCatalyst", 7: "iOSSimulator", 8: "tvOSSimulator",
             9: "watchOSSimulator", 10: "driverKit", 11: "visionOS"}

# Code signing ---------------------------------------------------------------
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT = 0xFADE8181
CSMAGIC_BLOBWRAPPER = 0xFADE0B01

CSSLOT_CODEDIRECTORY = 0
CSSLOT_INFOSLOT = 1
CSSLOT_REQUIREMENTS = 2
CSSLOT_RESOURCEDIR = 3
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7
CSSLOT_LAUNCH_CONSTRAINT_SELF = 8
CSSLOT_LAUNCH_CONSTRAINT_PARENT = 9
CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE = 10
CSSLOT_LIBRARY_CONSTRAINT = 11
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000
CSSLOT_SIGNATURESLOT = 0x10000

LAUNCH_CONSTRAINT_SLOTS = {
    CSSLOT_LAUNCH_CONSTRAINT_SELF: "self",
    CSSLOT_LAUNCH_CONSTRAINT_PARENT: "parent",
    CSSLOT_LAUNCH_CONSTRAINT_RESPONSIBLE: "responsible",
    CSSLOT_LIBRARY_CONSTRAINT: "library",
}

CS_FLAGS = {
    0x00000001: "valid", 0x00000002: "adhoc", 0x00000004: "get-task-allow",
    0x00000008: "installer", 0x00000010: "forced-lv", 0x00000020: "invalid-allowed",
    0x00000100: "hard", 0x00000200: "kill", 0x00000400: "check-expiration",
    0x00000800: "restrict", 0x00001000: "enforcement", 0x00002000: "library-validation",
    0x00004000: "entitlements-validated", 0x00008000: "nvram-unrestricted",
    0x00010000: "runtime", 0x00020000: "linker-signed",
}
CS_ADHOC = 0x2
CS_HARD = 0x100
CS_KILL = 0x200
CS_RESTRICT = 0x800
CS_ENFORCEMENT = 0x1000
CS_REQUIRE_LV = 0x2000
CS_RUNTIME = 0x10000
CS_LINKER_SIGNED = 0x20000

CS_EXECSEG_FLAGS = {
    0x1: "main-binary", 0x10: "allow-unsigned", 0x20: "debugger", 0x40: "jit",
    0x80: "skip-lv", 0x100: "can-load-cdhash", 0x200: "can-exec-cdhash",
}

HASH_TYPES = {1: ("sha1", 20), 2: ("sha256", 32), 3: ("sha256", 20), 4: ("sha384", 48)}

PREFERRED_ARCHS = ("arm64e", "arm64", "x86_64", "arm64_32", "i386", "arm")

INTERESTING_STRING_RE = re.compile(
    rb"(?:/private)?/(?:tmp|var/tmp)/[\x21-\x7e]*"
    rb"|/Users/Shared/[\x21-\x7e]*"
    # a shebang keeps its "#!": it is text of a script the program writes, not a program it runs
    rb"|(?:#! ?)?/bin/(?:ba|z)?sh(?: -c)?"
    rb"|(?:#! ?)?(?:/usr/bin/osascript|/usr/bin/python3?|/usr/bin/perl|/usr/bin/ruby)"
    rb"|DYLD_[A-Z_]+"
    rb"|/Library/PrivilegedHelperTools/[\x21-\x7e]*"
    rb"|com\.apple\.rootless[\w.]*"
)
PATH_STRING_RE = re.compile(rb"(?<![\x21-\x7e])/(?:System|usr|bin|sbin|Library|Applications|private|opt|var|etc|tmp|Users)"
                            rb"/[\x20-\x7e]{1,250}?(?=\x00)")


class MachOError(Exception):
    pass


# --------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------
@dataclass
class DylibRef:
    name: str
    kind: str  # load, weak, reexport, upward, lazy


@dataclass
class CodeDirectory:
    version: int = 0
    flags: int = 0
    identifier: str = ""
    team_id: str = ""
    hash_type: int = 0
    platform: int = 0
    exec_seg_flags: int = 0
    runtime_version: int = 0
    n_special_slots: int = 0
    n_code_slots: int = 0
    cdhash: str = ""

    @property
    def flag_names(self) -> List[str]:
        return [n for bit, n in CS_FLAGS.items() if self.flags & bit]

    @property
    def exec_seg_names(self) -> List[str]:
        return [n for bit, n in CS_EXECSEG_FLAGS.items() if self.exec_seg_flags & bit]


@dataclass
class CodeSignature:
    code_directories: List[CodeDirectory] = field(default_factory=list)
    entitlements: Dict[str, Any] = field(default_factory=dict)
    entitlements_source: str = ""  # xml, der or ""
    entitlements_xml: str = ""
    has_requirements: bool = False
    launch_constraints: Dict[str, Any] = field(default_factory=dict)
    has_cms: bool = False
    certificates: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def primary(self) -> Optional[CodeDirectory]:
        """The CodeDirectory the kernel would pick (strongest hash)."""
        if not self.code_directories:
            return None
        rank = {2: 3, 4: 4, 3: 2, 1: 1}
        return max(self.code_directories, key=lambda cd: rank.get(cd.hash_type, 0))

    @property
    def cdhashes(self) -> List[str]:
        return [cd.cdhash for cd in self.code_directories if cd.cdhash]

    @property
    def is_adhoc(self) -> bool:
        cd = self.primary
        return bool(cd and (cd.flags & CS_ADHOC)) or (cd is not None and not self.has_cms)


@dataclass
class Slice:
    arch: str
    cputype: int
    cpusubtype: int
    offset: int
    size: int
    filetype: int = 0
    header_flags: int = 0
    is_64: bool = True
    dylibs: List[DylibRef] = field(default_factory=list)
    id_dylib: str = ""
    rpaths: List[str] = field(default_factory=list)
    dyld_environment: List[str] = field(default_factory=list)
    segments: List[str] = field(default_factory=list)
    sections: Dict[str, tuple] = field(default_factory=dict)  # "SEG,sect" -> (fileoff, size)
    has_restrict_segment: bool = False
    encrypted: bool = False
    uuid: str = ""
    platform: str = ""
    min_os: str = ""
    sdk: str = ""
    has_main: bool = False
    imports: List[str] = field(default_factory=list)
    info_plist: Dict[str, Any] = field(default_factory=dict)
    launchd_plist: Dict[str, Any] = field(default_factory=dict)
    xpc_selectors: List[str] = field(default_factory=list)
    objc_markers: List[str] = field(default_factory=list)
    interesting_strings: List[str] = field(default_factory=list)
    path_strings: List[str] = field(default_factory=list)
    env_strings: List[str] = field(default_factory=list)          # names that look like path-valued env variables
    plugin_strings: List[str] = field(default_factory=list)       # plug-in folders
    requirement_strings: List[str] = field(default_factory=list)  # code requirements ("anchor apple ...")
    mentions_quarantine: bool = False
    env_uses: Dict[str, str] = field(default_factory=dict)       # env_strings -> read | unknown | other
    entitlement_checks: List[str] = field(default_factory=list)  # selectors and functions named after a check
    path_check_calls: str = ""  # client path and static code object: made "together", "apart", or "" (not read)
    requirement_calls: str = ""  # requirement built and running client checked: same three values
    location_keys: List[str] = field(default_factory=list)  # possible message keys that name a path or URL
    checks_mount: bool = False   # names the sandbox operation "file-mount"
    asks_root: bool = False      # has a message such as "must be run as root"
    tmp_uses: Dict[str, Any] = field(default_factory=dict)  # shared temp path -> how the code opens it
    signature: Optional[CodeSignature] = None
    errors: List[str] = field(default_factory=list)

    @property
    def filetype_name(self) -> str:
        return MH_FILETYPES.get(self.filetype, hex(self.filetype))

    @property
    def is_pie(self) -> bool:
        return bool(self.header_flags & MH_PIE)


@dataclass
class MachO:
    path: str
    is_fat: bool
    slices: List[Slice]

    @property
    def archs(self) -> List[str]:
        return [s.arch for s in self.slices]

    @property
    def preferred(self) -> Slice:
        by_arch = {s.arch: s for s in self.slices}
        for a in PREFERRED_ARCHS:
            if a in by_arch:
                return by_arch[a]
        return self.slices[0]


# --------------------------------------------------------------------------
# Quick checks (used by discovery, must be cheap)
# --------------------------------------------------------------------------
def sniff(path: str) -> Optional[int]:
    """Return the Mach-O filetype of ``path`` (first slice) or None.

    Reads at most a few hundred bytes. Used to filter millions of files fast.
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(32)
            if len(head) < 8:
                return None
            magic = struct.unpack(">I", head[:4])[0]
            if magic in (FAT_MAGIC, FAT_MAGIC_64):
                nfat = struct.unpack(">I", head[4:8])[0]
                if not 0 < nfat < 32:  # Java class files share 0xCAFEBABE
                    return None
                arch_sz = 32 if magic == FAT_MAGIC_64 else 20
                fh.seek(8)
                arch = fh.read(arch_sz)
                if len(arch) < arch_sz:
                    return None
                if magic == FAT_MAGIC_64:
                    off = struct.unpack(">Q", arch[8:16])[0]
                else:
                    off = struct.unpack(">I", arch[8:12])[0]
                fh.seek(off)
                head = fh.read(16)
                if len(head) < 16:
                    return None
            m = struct.unpack("<I", head[:4])[0]
            if m in (MH_MAGIC, MH_MAGIC_64):
                return struct.unpack("<I", head[12:16])[0]
            if m in (MH_CIGAM, MH_CIGAM_64):
                return struct.unpack(">I", head[12:16])[0]
    except (OSError, struct.error):
        return None
    return None


# --------------------------------------------------------------------------
# Minimal DER decoder (Apple DER entitlements / launch constraints)
# --------------------------------------------------------------------------
def _der_read(buf: bytes, pos: int):
    tag = buf[pos]
    pos += 1
    if tag & 0x1F == 0x1F:  # high tag number
        num = 0
        while True:
            b = buf[pos]
            pos += 1
            num = (num << 7) | (b & 0x7F)
            if not b & 0x80:
                break
        tag_num = num
    else:
        tag_num = tag & 0x1F
    length = buf[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    return tag, tag_num, buf[pos:pos + length], pos + length


def der_decode(buf: bytes) -> Any:
    """Decode Apple's DER plist encoding into Python objects (best effort)."""
    def decode_one(data: bytes, pos: int):
        tag, tag_num, content, nxt = _der_read(data, pos)
        cls = tag & 0xC0
        constructed = bool(tag & 0x20)
        if cls == 0 and tag_num == 1:  # BOOLEAN
            return content != b"\x00", nxt
        if cls == 0 and tag_num == 2:  # INTEGER
            return int.from_bytes(content, "big", signed=True), nxt
        if cls == 0 and tag_num in (12, 19, 22, 26):  # strings
            return content.decode("utf-8", "replace"), nxt
        if cls == 0 and tag_num == 4:
            return content.hex(), nxt
        if constructed and cls == 0 and tag_num == 16:  # SEQUENCE -> array
            return decode_list(content), nxt
        if constructed and cls == 0x80 and tag_num == 16:  # [16] -> dict
            out = {}
            for item in decode_list(content):
                if isinstance(item, list) and len(item) == 2:
                    out[str(item[0])] = item[1]
            return out, nxt
        if constructed:
            return decode_list(content), nxt
        return content.hex(), nxt

    def decode_list(data: bytes):
        items, p = [], 0
        while p < len(data):
            v, p = decode_one(data, p)
            items.append(v)
        return items

    value, _ = decode_one(buf, 0)
    # Top level is [APPLICATION 16] { INTEGER version, dict }
    if isinstance(value, list) and len(value) == 2 and isinstance(value[0], int):
        return value[1]
    return value


# --------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------
def _cstr(buf, off: int, limit: int = 4096) -> str:
    end = buf.find(b"\x00", off, off + limit)
    if end == -1:
        end = min(off + limit, len(buf))
    return bytes(buf[off:end]).decode("utf-8", "replace")


def _extract_cns(cms: bytes) -> List[str]:
    """Pull certificate CommonNames out of a CMS blob without an ASN.1 lib."""
    out: List[str] = []
    oid = b"\x06\x03\x55\x04\x03"  # id-at-commonName
    i = cms.find(oid)
    while i != -1:
        p = i + len(oid)
        if p + 2 <= len(cms) and cms[p] in (0x0C, 0x13, 0x14, 0x16):
            ln = cms[p + 1]
            if ln < 0x80:
                cn = cms[p + 2:p + 2 + ln].decode("utf-8", "replace")
                if cn not in out:
                    out.append(cn)
        i = cms.find(oid, i + 1)
    return out


def parse_code_signature(blob: bytes) -> CodeSignature:
    sig = CodeSignature()
    if len(blob) < 12:
        sig.errors.append("signature too small")
        return sig
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        sig.errors.append("bad superblob magic %#x" % magic)
        return sig
    if count > 64:
        sig.errors.append("absurd blob count")
        return sig
    for i in range(count):
        try:
            slot, off = struct.unpack_from(">II", blob, 12 + i * 8)
            bmagic, blen = struct.unpack_from(">II", blob, off)
        except struct.error:
            sig.errors.append("truncated blob index")
            break
        data = blob[off:off + blen]
        try:
            if bmagic == CSMAGIC_CODEDIRECTORY:
                sig.code_directories.append(_parse_cd(data))
            elif bmagic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
                xml = data[8:]
                sig.entitlements_xml = xml.decode("utf-8", "replace")
                try:
                    ents = plistlib.loads(xml)
                    if isinstance(ents, dict):
                        sig.entitlements = ents
                        sig.entitlements_source = "xml"
                except Exception as exc:  # malformed plist
                    sig.errors.append("entitlements plist: %s" % exc)
            elif bmagic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS:
                if not sig.entitlements:
                    try:
                        ents = der_decode(data[8:])
                        if isinstance(ents, dict):
                            sig.entitlements = ents
                            sig.entitlements_source = "der"
                    except Exception as exc:
                        sig.errors.append("der entitlements: %s" % exc)
            elif bmagic == CSMAGIC_REQUIREMENTS:
                sig.has_requirements = True
            elif bmagic == CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT:
                name = LAUNCH_CONSTRAINT_SLOTS.get(slot, str(slot))
                try:
                    sig.launch_constraints[name] = der_decode(data[8:])
                except Exception:
                    sig.launch_constraints[name] = True
            elif bmagic == CSMAGIC_BLOBWRAPPER:
                payload = data[8:]
                if len(payload) > 0:
                    sig.has_cms = True
                    sig.certificates = _extract_cns(payload)
        except (struct.error, IndexError) as exc:
            sig.errors.append("blob %d: %s" % (slot, exc))
    return sig


def _parse_cd(data: bytes) -> CodeDirectory:
    cd = CodeDirectory()
    (_, length, version, flags, _hash_off, ident_off, n_special, n_code,
     _code_limit) = struct.unpack_from(">IIIIIIIII", data, 0)
    hash_size, hash_type, platform, _page = struct.unpack_from(">BBBB", data, 36)
    cd.version, cd.flags, cd.hash_type, cd.platform = version, flags, hash_type, platform
    cd.n_special_slots, cd.n_code_slots = n_special, n_code
    cd.identifier = _cstr(data, ident_off) if ident_off else ""
    if version >= 0x20200 and len(data) >= 52:
        team_off = struct.unpack_from(">I", data, 48)[0]
        if team_off:
            cd.team_id = _cstr(data, team_off)
    if version >= 0x20400 and len(data) >= 88:
        cd.exec_seg_flags = struct.unpack_from(">Q", data, 80)[0]
    if version >= 0x20500 and len(data) >= 92:
        cd.runtime_version = struct.unpack_from(">I", data, 88)[0]
    algo = HASH_TYPES.get(hash_type)
    if algo:
        digest = hashlib.new(algo[0], data[:length]).digest()
        cd.cdhash = digest[:20].hex()
    return cd


def _parse_slice(buf, sl: Slice, deep: bool = True) -> None:
    base = sl.offset
    magic = struct.unpack_from("<I", buf, base)[0]
    if magic in (MH_MAGIC, MH_MAGIC_64):
        e = "<"
    elif magic in (MH_CIGAM, MH_CIGAM_64):
        e = ">"
    else:
        raise MachOError("bad mach-o magic %#x at %d" % (magic, base))
    sl.is_64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    cputype, cpusub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(e + "iiIIII", buf, base + 4)
    sl.cputype, sl.cpusubtype, sl.filetype, sl.header_flags = cputype, cpusub, filetype, flags
    if not sl.arch or sl.arch == "unknown":
        sl.arch = arch_name(cputype, cpusub)
    hdr = 32 if sl.is_64 else 28
    p = base + hdr
    end = p + sizeofcmds
    if end > len(buf) or ncmds > 10000:
        raise MachOError("load commands out of bounds")

    symtab = None
    chained = None
    codesig = None
    for _ in range(ncmds):
        if p + 8 > end:
            sl.errors.append("truncated load command")
            break
        cmd, cmdsize = struct.unpack_from(e + "II", buf, p)
        if cmdsize < 8 or p + cmdsize > end:
            sl.errors.append("bad cmdsize")
            break
        if cmd in DYLIB_COMMANDS:
            name_off = struct.unpack_from(e + "I", buf, p + 8)[0]
            sl.dylibs.append(DylibRef(_cstr(buf, p + name_off, cmdsize), DYLIB_COMMANDS[cmd]))
        elif cmd == LC_ID_DYLIB:
            name_off = struct.unpack_from(e + "I", buf, p + 8)[0]
            sl.id_dylib = _cstr(buf, p + name_off, cmdsize)
        elif cmd == LC_RPATH:
            off = struct.unpack_from(e + "I", buf, p + 8)[0]
            sl.rpaths.append(_cstr(buf, p + off, cmdsize))
        elif cmd == LC_DYLD_ENVIRONMENT:
            off = struct.unpack_from(e + "I", buf, p + 8)[0]
            sl.dyld_environment.append(_cstr(buf, p + off, cmdsize))
        elif cmd in (LC_SEGMENT_64, LC_SEGMENT):
            if cmd == LC_SEGMENT_64:
                segname, _va, _vs, fileoff, filesize, _mp, _ip, nsects, _fl = struct.unpack_from(
                    e + "16sQQQQiiII", buf, p + 8)
                sect_fmt, sect_sz, first = e + "16s16sQQI", 80, p + 72
            else:
                segname, _va, _vs, fileoff, filesize, _mp, _ip, nsects, _fl = struct.unpack_from(
                    e + "16sIIIIiiII", buf, p + 8)
                sect_fmt, sect_sz, first = e + "16s16sIII", 68, p + 56
            seg = segname.rstrip(b"\x00").decode("latin-1")
            sl.segments.append(seg)
            if seg.upper() == "__RESTRICT":
                sl.has_restrict_segment = True
            for j in range(min(nsects, 512)):
                so = first + j * sect_sz
                if so + sect_sz > p + cmdsize:
                    break
                sname, sseg, _addr, ssize, soff = struct.unpack_from(sect_fmt, buf, so)
                key = "%s,%s" % (sseg.rstrip(b"\x00").decode("latin-1"),
                                 sname.rstrip(b"\x00").decode("latin-1"))
                sl.sections[key] = (soff, ssize)
                if key.upper() == "__RESTRICT,__RESTRICT":
                    sl.has_restrict_segment = True
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from(e + "IIII", buf, p + 8)
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            chained = struct.unpack_from(e + "II", buf, p + 8)
        elif cmd == LC_CODE_SIGNATURE:
            codesig = struct.unpack_from(e + "II", buf, p + 8)
        elif cmd == LC_UUID:
            sl.uuid = bytes(buf[p + 8:p + 24]).hex().upper()
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            cryptid = struct.unpack_from(e + "III", buf, p + 8)[2]
            sl.encrypted = cryptid != 0
        elif cmd == LC_BUILD_VERSION:
            plat, minos, sdk = struct.unpack_from(e + "III", buf, p + 8)
            sl.platform = PLATFORMS.get(plat, str(plat))
            sl.min_os, sl.sdk = _ver(minos), _ver(sdk)
        elif cmd == LC_VERSION_MIN_MACOSX:
            minos, sdk = struct.unpack_from(e + "II", buf, p + 8)
            sl.platform, sl.min_os, sl.sdk = "macOS", _ver(minos), _ver(sdk)
        elif cmd == LC_MAIN:
            sl.has_main = True
        p += cmdsize

    if codesig:
        off, size = codesig
        start = base + off
        if 0 < size and start + size <= len(buf):
            sl.signature = parse_code_signature(bytes(buf[start:start + size]))
        else:
            sl.errors.append("code signature out of bounds")

    if not deep:
        return

    imports = set()
    if symtab:
        imports.update(_symtab_imports(buf, base, e, sl.is_64, *symtab))
    if chained:
        imports.update(_chained_imports(buf, base, *chained))
    sl.imports = sorted(imports)

    sec = sl.sections
    if "__TEXT,__info_plist" in sec:
        sl.info_plist = _section_plist(buf, base, sec["__TEXT,__info_plist"])
    if "__TEXT,__launchd_plist" in sec:
        sl.launchd_plist = _section_plist(buf, base, sec["__TEXT,__launchd_plist"])
    if "__TEXT,__objc_methname" in sec:
        sl.xpc_selectors, sl.objc_markers, sl.entitlement_checks = _xpc_selectors(buf, base, sec["__TEXT,__objc_methname"])
    if "__TEXT,__cstring" in sec:
        sl.interesting_strings = _interesting_strings(buf, base, sec["__TEXT,__cstring"])
        sl.path_strings = _path_strings(buf, base, sec["__TEXT,__cstring"])
        _pattern_strings(buf, base, sec["__TEXT,__cstring"], sl)
    if "__TEXT,__oslogstring" in sec:  # texts that are only logged live in a section of their own
        off, size = sec["__TEXT,__oslogstring"]
        _refusals(bytes(buf[base + off:base + off + min(size, 16_000_000)]), sl)
    sl.entitlement_checks = sorted(set(sl.entitlement_checks) | {
        s.lstrip("_") for s in imports if ENTITLEMENT_CHECK_RE.search(s) and not s.startswith("_SecTask")})[:20]
    if cputype == codescan.CPU_ARM64 and sl.is_64:
        try:
            _read_code(buf, base, sl, imports)
        except Exception as exc:  # optional detail: never lose the binary over it
            sl.errors.append("codescan: %s" % exc)


def _read_code(buf, base, sl: Slice, imports: set) -> None:
    """Facts that only the instructions can tell."""
    fixed = [p for p in sl.interesting_strings if codescan.is_fixed_shared_path(p)]
    if fixed:
        sl.tmp_uses = codescan.path_uses(buf, base, fixed)
    if sl.env_strings and imports.intersection(IMPORT_GROUPS["env_read"]):
        sl.env_uses = codescan.env_uses(buf, base, sl.env_strings)
    static = imports.intersection(IMPORT_GROUPS["static_code"])
    client = imports.intersection(IMPORT_GROUPS["pid_to_path"])
    if static and client:
        sl.path_check_calls = codescan.calls_together(buf, base, client, static)
    requirement = imports.intersection(IMPORT_GROUPS["requirement"])
    running = imports.intersection(IMPORT_GROUPS["check_running"])
    if sl.requirement_strings and requirement and running:
        sl.requirement_calls = codescan.calls_together(buf, base, requirement, running)


def _ver(v: int) -> str:
    return "%d.%d.%d" % (v >> 16, (v >> 8) & 0xFF, v & 0xFF)


def arch_name(cputype: int, cpusub: int) -> str:
    name = CPU_NAMES.get(cputype, "unknown")
    if name == "arm64" and (cpusub & 0xFF) == 2:
        return "arm64e"
    return name


def _symtab_imports(buf, base, e, is64, symoff, nsyms, stroff, strsize):
    out = []
    nl = 16 if is64 else 12
    s0, st0 = base + symoff, base + stroff
    if nsyms > 2_000_000 or s0 + nsyms * nl > len(buf) or st0 + strsize > len(buf):
        return out
    for i in range(nsyms):
        o = s0 + i * nl
        strx, ntype = struct.unpack_from(e + "IB", buf, o)
        if ntype & 0xE0:  # stab
            continue
        if (ntype & 0x0E) == 0 and (ntype & 0x01) and 0 < strx < strsize:
            out.append(_cstr(buf, st0 + strx, 512))
    return out


def _chained_imports(buf, base, dataoff, datasize):
    out = []
    o = base + dataoff
    if o + 28 > len(buf):
        return out
    (_ver_, _starts, imports_off, symbols_off, count, fmt, sym_fmt) = struct.unpack_from("<IIIIIII", buf, o)
    if sym_fmt != 0 or count > 1_000_000:
        return out
    size = {1: 4, 2: 8, 3: 16}.get(fmt)
    if not size:
        return out
    for i in range(count):
        io = o + imports_off + i * size
        if io + size > len(buf):
            break
        if fmt == 3:
            name_off = struct.unpack_from("<Q", buf, io)[0] >> 32
        else:
            name_off = struct.unpack_from("<I", buf, io)[0] >> 9
        out.append(_cstr(buf, o + symbols_off + name_off, 512))
    return out


def _section_plist(buf, base, sect) -> Dict[str, Any]:
    off, size = sect
    if not size or size > 4_000_000:
        return {}
    data = bytes(buf[base + off:base + off + size]).rstrip(b"\x00")
    try:
        val = plistlib.loads(data)
        return val if isinstance(val, dict) else {}
    except Exception:
        return {}


# Selectors revealing how an NSXPC server validates its clients
OBJC_MARKERS = {b"processIdentifier", b"auditToken", b"setCodeSigningRequirement:",
                b"valueForEntitlement:", b"effectiveUserIdentifier", b"setExportedInterface:",
                b"listener:shouldAcceptNewConnection:", b"initWithMachServiceName:",
                b"setConnectionCodeSigningRequirement:", b"anonymousListener",
                # decoding what a client sent: old unarchivers without secure coding, predicates that get evaluated
                b"unarchiveObjectWithData:", b"unarchiveObjectWithFile:",
                b"unarchiveTopLevelObjectWithData:error:", b"allowEvaluation",
                b"applicationSupportsSecureRestorableState:"}


# isEntitled, checkEntitlement:forConnection:, FooClientHasEntitlement... but not the "entitlements" of a file, nor
# a property such as isEntitledToUseX
ENTITLEMENT_CHECK_RE = re.compile(r"(?:has|check|verif|valid|require|ensure|(?<!predicate)for(?=entitle)|connection|client|peer|token|bool)"
                                  r"\w*entitle(?:ment|d)|entitlement\w*:?\w*(?:connection|client|token|check|valid)"
                                  r"|\bisEntitled(?:$|:|For|With)|isPeerTrusted"
                                  # checks that live in a framework
                                  r"|(?<!in)ValidateConnection(?!Interval|Latency)|XPCPeerRequirement|ServicePermissions$|canAccessLocations:",
                                  re.I)


def _xpc_selectors(buf, base, sect, limit=300):
    off, size = sect
    data = bytes(buf[base + off:base + off + min(size, 8_000_000)])
    out, markers, checks = [], set(), set()
    for s in data.split(b"\x00"):
        if len(checks) < 20 and (b"ntitle" in s or b"onnection" in s or b"canAccess" in s or b"PeerTrusted" in s) and ENTITLEMENT_CHECK_RE.search(s.decode("latin-1")):
            checks.add(s.decode("utf-8", "replace"))
        if s in OBJC_MARKERS:
            markers.add(s.decode())
        if len(out) < limit and (s.endswith(b"Reply:") or b"withReply:" in s or b"WithReply:" in s):
            out.append(s.decode("utf-8", "replace"))
    return out, sorted(markers), sorted(checks)


def _interesting_strings(buf, base, sect, limit=100) -> List[str]:
    off, size = sect
    data = bytes(buf[base + off:base + off + min(size, 16_000_000)])
    out: List[str] = []
    seen = set()
    for m in INTERESTING_STRING_RE.finditer(data):
        s = m.group(0).decode("utf-8", "replace")
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                break
    return out


ENV_NAME_RE = re.compile(rb"(?<![^\x00])[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:DIR|DIRECTORY|PATH|FILE|FILENAME|LOG|LOGFILE|ROOT|"
                         rb"PLUGINS?|CONFIG|DYLIB|LIBRARY|LIBRARIES|COMMAND|CMD|SHELL|EDITOR|OUTPUT)(?=\x00)")
PLUGIN_RE = re.compile(rb"Plug-?[Ii]ns?(?=[/\x00])")
# a folder, not a message that mentions plug-ins
PLUGIN_DIR_RE = re.compile(r"/?(?:[A-Z][\w-]*)?Plug-?[Ii]ns/?|(?=.*/)[^:,;=!?\"'<>()|]*")
# "tool must be run as root", but not "tool diagnose must be run as root": there only one command needs it
ASKS_ROOT_RE = re.compile(rb"(?:[^:]{1,40}: )?(?:this [\w-]+ |\S+ )?(?:must|needs?|requires?)\b.{0,40}"
                          rb"\b(?:root|super-?user|sudo)\b", re.I | re.S)
LOCATION_KEY_RE = re.compile(rb"(?<![^\x00])([\w.-]{0,30}(?:[Pp]ath|PATH|[Uu]rl|URL|[Dd]irectory))(?=\x00)")
# names that end like a location and are none: C and JavaScript functions, settings of the environment, services
NO_LOCATION_RE = re.compile(rb"__.*|_[A-Z0-9_]+|(?:Is|Active|Open)Directory|XCTest.*")
# what a server logs or answers when the client may not ask
REFUSAL_RE = re.compile(rb"\b(?:not (?:\w+ )?entitled|(?:missing|lacks?|without|requires?|does not have)(?: [^\s\x00]+){0,3} "
                        rb"entitlement)\b", re.I)
ROOT_WORD_RE = re.compile(rb"root|super-?user|sudo", re.I)
REQUIREMENT_RE = re.compile(rb"\banchor (?:apple|trusted)\b")


def _whole_strings(data: bytes, regex, limit: int) -> List[str]:
    """The complete C strings that contain a match of ``regex``."""
    out: List[str] = []
    for m in regex.finditer(data):
        start = data.rfind(b"\x00", 0, m.start()) + 1
        end = data.find(b"\x00", m.end())
        s = data[start:end if end != -1 else len(data)].decode("utf-8", "replace")
        if len(s) <= 1000 and s not in out:
            out.append(s)
            if len(out) >= limit:
                break
    return out


def _asks_root(data: bytes) -> bool:
    for m in ROOT_WORD_RE.finditer(data):  # rare word first: the full expression is slow over a whole section
        start = data.rfind(b"\x00", 0, m.start()) + 1
        if m.start() - start < 200 and ASKS_ROOT_RE.match(data[start:m.end() + 1]):
            return True
    return False


def _refusals(data: bytes, sl: Slice) -> None:
    sl.entitlement_checks += ["message: " + s[:80] for s in _whole_strings(data, REFUSAL_RE, 3)]


def _pattern_strings(buf, base, sect, sl: Slice) -> None:
    off, size = sect
    data = bytes(buf[base + off:base + off + min(size, 16_000_000)])
    sl.env_strings = sorted({m.group(0).decode() for m in ENV_NAME_RE.finditer(data)})[:60]
    sl.plugin_strings = [s for s in _whole_strings(data, PLUGIN_RE, 200) if PLUGIN_DIR_RE.fullmatch(s)][:30]
    sl.location_keys = sorted({m.group(1).decode() for m in LOCATION_KEY_RE.finditer(data)
                               if not NO_LOCATION_RE.fullmatch(m.group(1))})[:20]
    _refusals(data, sl)
    sl.checks_mount = b"\x00file-mount" in b"\x00" + data
    sl.asks_root = _asks_root(data)
    sl.requirement_strings = _whole_strings(data, REQUIREMENT_RE, 20)
    sl.mentions_quarantine = b"com.apple.quarantine" in data


SOURCE_EXT = (".rs", ".c", ".cc", ".cpp", ".m", ".mm", ".h", ".hpp", ".swift", ".go", ".s")


def _path_strings(buf, base, sect, limit=400) -> List[str]:
    """Absolute paths in __cstring (spawn targets, config files, scripts...)."""
    off, size = sect
    data = bytes(buf[base + off:base + off + min(size, 16_000_000)])
    out: List[str] = []
    seen = set()
    for m in PATH_STRING_RE.finditer(data):
        s = m.group(0).decode("utf-8", "replace")
        if s.endswith(SOURCE_EXT) or "/.cargo/" in s or "/BuildRoot/" in s or "/Volumes/" in s[:9]:
            continue
        if s not in seen and "%" not in s[:2]:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                break
    return out


def parse(path: str, deep: bool = True) -> MachO:
    """Parse ``path``. Raises MachOError for non Mach-O / corrupt files."""
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        if size < 32:
            raise MachOError("file too small")
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            return _parse_buf(path, mm, deep)
        finally:
            mm.close()


def parse_bytes(data: bytes, path: str = "<memory>", deep: bool = True) -> MachO:
    return _parse_buf(path, data, deep)


def _parse_buf(path, buf, deep) -> MachO:
    magic_be = struct.unpack_from(">I", buf, 0)[0]
    slices: List[Slice] = []
    is_fat = False
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", buf, 4)[0]
        if not 0 < nfat < 32:
            raise MachOError("not a fat binary")
        is_fat = True
        for i in range(nfat):
            if magic_be == FAT_MAGIC_64:
                ct, cs, off, sz = struct.unpack_from(">iiQQ", buf, 8 + i * 32)
            else:
                ct, cs, off, sz = struct.unpack_from(">iiII", buf, 8 + i * 20)
            if off + sz > len(buf):
                continue
            slices.append(Slice(arch_name(ct, cs), ct, cs, off, sz))
    else:
        m = struct.unpack_from("<I", buf, 0)[0]
        if m not in (MH_MAGIC, MH_MAGIC_64, MH_CIGAM, MH_CIGAM_64):
            raise MachOError("not a Mach-O file")
        slices.append(Slice("unknown", 0, 0, 0, len(buf)))
    if not slices:
        raise MachOError("no valid slices")
    for sl in slices:
        try:
            _parse_slice(buf, sl, deep)
        except (struct.error, MachOError) as exc:
            sl.errors.append(str(exc))
    return MachO(path, is_fat, slices)
