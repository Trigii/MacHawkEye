"""Build small but structurally valid Mach-O files for tests (no toolchain needed)."""
import plistlib
import struct

from machawkeye import macho

CPU_ARM64 = 12 | 0x01000000


def _pad(b: bytes, align: int = 8) -> bytes:
    return b + b"\x00" * ((-len(b)) % align)


def _lc_str(cmd: int, s: str, header_extra: bytes = b"") -> bytes:
    # cmd, cmdsize, offset, [extra], string
    off = 12 + len(header_extra)
    body = s.encode() + b"\x00"
    total = _pad(struct.pack("<III", cmd, 0, off) + header_extra + body)
    return struct.pack("<II", cmd, len(total)) + total[8:]


def dylib_cmd(name: str, kind: str = "load") -> bytes:
    cmd = {v: k for k, v in macho.DYLIB_COMMANDS.items()}[kind]
    return _lc_str(cmd, name, struct.pack("<III", 2, 0x10000, 0x10000))


def code_directory(identifier="com.test.bin", team="", flags=0, platform=0, exec_seg=0, version=0x20500) -> bytes:
    ident = identifier.encode() + b"\x00"
    teamb = team.encode() + b"\x00" if team else b""
    hdr_len = 96
    ident_off = hdr_len
    team_off = ident_off + len(ident) if team else 0
    hash_off = hdr_len + len(ident) + len(teamb)
    n_code = 1
    hashes = b"\x11" * 32 * n_code
    length = hash_off + len(hashes)
    hdr = struct.pack(">IIIIIIIII", macho.CSMAGIC_CODEDIRECTORY, length, version, flags, hash_off, ident_off,
                      0, n_code, 0x4000)
    hdr += struct.pack(">BBBB", 32, 2, platform, 12)
    hdr += struct.pack(">I", 0)           # spare2
    hdr += struct.pack(">I", 0)           # scatter
    hdr += struct.pack(">I", team_off)    # team
    hdr += struct.pack(">I", 0)           # spare3
    hdr += struct.pack(">Q", 0)           # codeLimit64
    hdr += struct.pack(">QQQ", 0, 0x4000, exec_seg)
    hdr += struct.pack(">II", 0, 0)       # runtime, preEncrypt
    assert len(hdr) == hdr_len, len(hdr)
    return hdr + ident + teamb + hashes


def _blob(magic: int, payload: bytes) -> bytes:
    return struct.pack(">II", magic, 8 + len(payload)) + payload


def fake_cms(cns):
    out = b"\x30\x80"
    for cn in cns:
        b = cn.encode()
        out += b"\x06\x03\x55\x04\x03\x0c" + bytes([len(b)]) + b
    return out


def superblob(cd: bytes, entitlements=None, cms_cns=None, launch_constraints=False) -> bytes:
    blobs = [(0, cd)]
    if entitlements is not None:
        blobs.append((5, _blob(macho.CSMAGIC_EMBEDDED_ENTITLEMENTS, plistlib.dumps(entitlements))))
    if launch_constraints:
        # [APPLICATION 16] { INTEGER 1, [16] { SEQ { UTF8 "ccat", INTEGER 1 } } }
        inner = b"\x30\x09\x0c\x04ccat\x02\x01\x01"
        dct = b"\xb0" + bytes([len(inner)]) + inner
        der = b"\x70" + bytes([3 + len(dct)]) + b"\x02\x01\x01" + dct
        blobs.append((8, _blob(macho.CSMAGIC_EMBEDDED_LAUNCH_CONSTRAINT, der)))
    blobs.append((2, _blob(macho.CSMAGIC_REQUIREMENTS, struct.pack(">I", 0))))
    if cms_cns is not None:
        blobs.append((0x10000, _blob(macho.CSMAGIC_BLOBWRAPPER, fake_cms(cms_cns))))
    index_len = 12 + 8 * len(blobs)
    off = index_len
    index = b""
    data = b""
    for slot, b in blobs:
        index += struct.pack(">II", slot, off)
        data += b
        off += len(b)
    return struct.pack(">III", macho.CSMAGIC_EMBEDDED_SIGNATURE, index_len + len(data), len(blobs)) + index + data


def build(dylibs=(), rpaths=(), imports=(), cstrings=(), selectors=(), info_plist=None,
          filetype=macho.MH_EXECUTE, sign=True, identifier="com.test.bin", team="", cs_flags=0,
          platform=0, entitlements=None, cms_cns=None, launch_constraints=False, restrict=False,
          dyld_env=()) -> bytes:
    sections = []  # (segname, sectname, data)
    if cstrings:
        sections.append(("__TEXT", "__cstring", b"".join(s.encode() + b"\x00" for s in cstrings)))
    if selectors:
        sections.append(("__TEXT", "__objc_methname", b"".join(s.encode() + b"\x00" for s in selectors)))
    if info_plist is not None:
        sections.append(("__TEXT", "__info_plist", plistlib.dumps(info_plist)))

    # string table / symbols
    strtab = b"\x00"
    syms = []
    for name in imports:
        syms.append(len(strtab))
        strtab += name.encode() + b"\x00"
    strtab = _pad(strtab)

    def make_cmds(data_off_map):
        cmds = []
        # __TEXT segment with sections
        nsect = len(sections)
        seg = struct.pack("<II16sQQQQiiII", macho.LC_SEGMENT_64, 72 + 80 * nsect, b"__TEXT", 0x100000000, 0x4000,
                          0, 0x4000, 5, 5, nsect, 0)
        for i, (sg, sc, d) in enumerate(sections):
            seg += struct.pack("<16s16sQQIIIIIIII", sc.encode(), sg.encode(), 0, len(d), data_off_map["sect%d" % i],
                               0, 0, 0, 0, 0, 0, 0)
        cmds.append(seg)
        if restrict:
            cmds.append(struct.pack("<II16sQQQQiiII", macho.LC_SEGMENT_64, 72, b"__RESTRICT", 0, 0, 0, 0, 0, 0, 0, 0))
        cmds.append(struct.pack("<II16sQQQQiiII", macho.LC_SEGMENT_64, 72, b"__LINKEDIT", 0, 0, 0, 0, 1, 1, 0, 0))
        for name, kind in dylibs:
            cmds.append(dylib_cmd(name, kind))
        for r in rpaths:
            cmds.append(_lc_str(macho.LC_RPATH, r))
        for d in dyld_env:
            cmds.append(_lc_str(macho.LC_DYLD_ENVIRONMENT, d))
        cmds.append(struct.pack("<IIIIII", macho.LC_SYMTAB, 24, data_off_map["sym"], len(syms),
                                data_off_map["str"], len(strtab)))
        if sign:
            cmds.append(struct.pack("<IIII", macho.LC_CODE_SIGNATURE, 16, data_off_map["sig"], data_off_map["siglen"]))
        cmds.append(struct.pack("<IIQQ", macho.LC_MAIN, 24, 0, 0))
        return cmds

    sig = superblob(code_directory(identifier, team, cs_flags, platform), entitlements, cms_cns,
                    launch_constraints) if sign else b""
    # two passes: compute sizes then offsets
    dummy = {"sym": 0, "str": 0, "sig": 0, "siglen": len(sig)}
    dummy.update({"sect%d" % i: 0 for i in range(len(sections))})
    cmds_len = sum(len(c) for c in make_cmds(dummy))
    off = 32 + cmds_len
    off += (-off) % 16
    offs = {"siglen": len(sig)}
    body = b""
    for i, (_, _, d) in enumerate(sections):
        offs["sect%d" % i] = off + len(body)
        body += _pad(d, 16)
    offs["sym"] = off + len(body)
    symtab = b"".join(struct.pack("<IBBHQ", sx, 0x01, 0, 0, 0) for sx in syms)
    body += symtab
    offs["str"] = off + len(body)
    body += strtab
    body = _pad(body, 16)
    offs["sig"] = off + len(body)
    body += sig
    cmds = make_cmds(offs)
    cmd_bytes = b"".join(cmds)
    header = struct.pack("<IiiIIII", macho.MH_MAGIC_64, CPU_ARM64, 0, filetype, len(cmds), len(cmd_bytes),
                         macho.MH_PIE) + b"\x00" * 4
    head = header + cmd_bytes
    head += b"\x00" * ((32 + cmds_len + ((-(32 + cmds_len)) % 16)) - len(head))
    return head + body


def fat(*thin: bytes) -> bytes:
    n = len(thin)
    off = 0x4000
    hdr = struct.pack(">II", macho.FAT_MAGIC, n)
    data = b""
    entries = b""
    for t in thin:
        entries += struct.pack(">iiIII", CPU_ARM64, 0, off + len(data), len(t), 14)
        data += t + b"\x00" * ((-len(t)) % 0x4000)
    head = hdr + entries
    return head + b"\x00" * (off - len(head)) + data
