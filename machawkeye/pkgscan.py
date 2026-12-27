"""Installer package auditing.

Scripts inside a package run as root, and those of Apple-signed packages used to
run (some still do) with the right to change SIP-protected files. Several SIP
bypasses were found by collecting packages, unpacking only their scripts and
reading them for a few recurring mistakes. This module does the same: it opens
flat packages (XAR) without extracting them to disk or running anything, and
reports the lines that repeat a known mistake.

Everything here reads untrusted files: sizes are capped and nothing is executed.
"""
from __future__ import annotations

import base64
import binascii
import bz2
import gzip
import io
import os
import plistlib
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple
from xml.etree import ElementTree

from .macho import _extract_cns

MAX_TOC = 64 * 1024 * 1024
MAX_SCRIPTS = 64 * 1024 * 1024
MAX_SCRIPT = 2 * 1024 * 1024
# names Installer runs by itself, in flat and in old bundle packages
ENTRY_SCRIPTS = {"preinstall", "postinstall", "preflight", "postflight", "preupgrade", "postupgrade",
                 "InstallationCheck", "VolumeCheck"}
SEVERITIES = ["high", "medium", "low"]


class PkgError(Exception):
    pass


@dataclass
class Script:
    package: str      # component identifier, or its folder in the archive
    name: str
    text: str
    entry: bool       # Installer runs it, as opposed to a file next to it


@dataclass
class Package:
    path: str
    signer: str = ""
    apple_signed: bool = False   # what the certificate says: the signature itself is not verified
    components: List[Dict[str, str]] = field(default_factory=list)
    scripts: List[Script] = field(default_factory=list)
    binaries: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    issues: List[Dict[str, Any]] = field(default_factory=list)
    # script Installer runs -> does it keep the right to change SIP files: "yes", "no (why)" or "unknown (why)"
    keeps_sip: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"path": self.path, "signer": self.signer, "apple_signed": self.apple_signed,
                "components": self.components, "scripts": ["%s/%s" % (s.package, s.name) for s in self.scripts],
                "binaries": self.binaries, "warnings": self.warnings, "issues": self.issues,
                "keeps_sip": self.keeps_sip}


# --------------------------------------------------------------------------
# Containers: XAR and cpio
# --------------------------------------------------------------------------
def _inflate(data: bytes, limit: int, wbits: int = 15) -> bytes:
    d = zlib.decompressobj(wbits)
    out = d.decompress(data, limit)
    if d.unconsumed_tail:
        raise PkgError("compressed data larger than %d bytes" % limit)
    return out


def _bunzip(data: bytes, limit: int) -> bytes:
    d = bz2.BZ2Decompressor()
    out = d.decompress(data, limit)
    if not d.eof:
        raise PkgError("bzip2 data cut short or larger than %d bytes" % limit)
    return out


def _xar_toc(fh) -> Tuple[ElementTree.Element, int]:
    head = fh.read(28)
    if len(head) < 28 or head[:4] != b"xar!":
        raise PkgError("not a flat package (no XAR header)")
    hsize, _version, clen, ulen, _alg = struct.unpack(">HHQQI", head[4:28])
    if clen > MAX_TOC or ulen > MAX_TOC or hsize < 28:
        raise PkgError("table of contents too large")
    fh.seek(hsize)
    try:
        xml = _inflate(fh.read(clen), MAX_TOC)
    except zlib.error as exc:
        raise PkgError("bad table of contents: %s" % exc)
    if b"<!DOCTYPE" in xml or b"<!ENTITY" in xml:
        raise PkgError("table of contents declares entities")
    try:
        toc = ElementTree.fromstring(xml).find("toc")
    except ElementTree.ParseError as exc:
        raise PkgError("bad table of contents: %s" % exc)
    if toc is None:
        raise PkgError("no table of contents")
    return toc, hsize + clen


def _xar_files(node: ElementTree.Element, prefix: str = "") -> Iterator[Tuple[str, ElementTree.Element]]:
    stack = [(node, prefix)]
    while stack:
        parent, where = stack.pop()
        for f in parent.findall("file"):
            path = where + (f.findtext("name") or "?")
            yield path, f
            stack.append((f, path + "/"))


def _xar_read(fh, heap: int, f: ElementTree.Element, limit: int) -> bytes:
    data = f.find("data")
    if data is None:
        return b""
    try:
        off, length = int(data.findtext("offset") or 0), int(data.findtext("length") or 0)
    except ValueError:
        raise PkgError("bad entry in the table of contents")
    if off < 0 or not 0 <= length <= limit:
        raise PkgError("entry larger than %d bytes" % limit)
    fh.seek(heap + off)
    raw = fh.read(length)
    enc = data.find("encoding")
    style = enc.get("style", "") if enc is not None else ""
    # XAR writers label zlib streams "application/x-gzip"
    if style.endswith("x-gzip"):
        return _inflate(raw, limit)
    if style.endswith("x-bzip2"):
        return _bunzip(raw, limit)
    if style and not style.endswith("octet-stream"):
        raise PkgError("unknown compression %s" % style[:60])
    return raw


def _cpio(data: bytes) -> Iterator[Tuple[str, bytes]]:
    """Entries of an odc (070707) or newc (070701/2) archive."""
    p = 0
    while p + 6 <= len(data):
        magic = data[p:p + 6]
        try:
            if magic == b"070707":
                nsize, fsize = int(data[p + 59:p + 65], 8), int(data[p + 65:p + 76], 8)
                start = p + 76
                body = start + nsize
                nxt = body + fsize
            elif magic in (b"070701", b"070702"):
                fsize, nsize = int(data[p + 54:p + 62], 16), int(data[p + 94:p + 102], 16)
                start = p + 110
                body = (start + nsize + 3) & ~3
                nxt = (body + fsize + 3) & ~3
            else:
                raise PkgError("unknown cpio format")
        except ValueError:
            raise PkgError("corrupt cpio header")
        name = data[start:start + nsize].rstrip(b"\x00").decode("utf-8", "replace")
        if name == "TRAILER!!!":
            return
        yield name, data[body:body + fsize]
        p = nxt


def _unpack_scripts(blob: bytes) -> Iterator[Tuple[str, bytes]]:
    if blob[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(blob)) as gz:
            blob = gz.read(MAX_SCRIPTS + 1)
        if len(blob) > MAX_SCRIPTS:
            raise PkgError("scripts larger than %d bytes" % MAX_SCRIPTS)
    elif blob[:4] == b"pbzx":
        raise PkgError("scripts compressed with pbzx: expand the package with `pkgutil --expand` and scan the folder")
    return _cpio(blob)


# --------------------------------------------------------------------------
# Script checks
# --------------------------------------------------------------------------
TMP = r"(?:/private)?(?:/tmp|/var/tmp|/Users/Shared)/[^\s\"'`;|&)<>]+"
TMP_RE = re.compile(TMP)
WRITES_RE = re.compile(r">>?\s*[\"']?" + TMP
                       + r"|\b(?:cp|mv|ditto|tee|touch|mkdir|install|unzip|tar|hdiutil|curl|rsync|ln)\b.*" + TMP)
RUNS_RE = re.compile(r"(?:^|[;&|(]|\b(?:sudo|exec|sh|bash|zsh|source|\.)\s)\s*[\"']?" + TMP)
ENV_RE = re.compile(r"\$\{?(USER|HOME|LOGNAME|SHELL|TMPDIR|EDITOR)\b\}?")
ENV_DANGER_RE = re.compile(r"\b(?:sudo|su|eval|launchctl|sh -c|bash -c|zsh -c|osascript|dscl)\b")
TARGET = r"[\"']?\$\{?(?:3|2|DSTVOLUME|DSTROOT|TARGET(?:_?(?:DIR|VOLUME))?)\}?[\"']?/"
TARGET_RUN_RE = re.compile(r"(?:^|[;&|(]|\b(?:exec|sudo|sh|bash|zsh|source|\.|then|do)\s)\s*" + TARGET + r"\S+")
APP_RUN_RE = re.compile(r"(?:^|[;&|(]|\b(?:exec|sudo|then|do)\s)\s*[\"']?(?:\$\{?\w+\}?)?/Applications/.+?\.app/Contents/")
SIP_RE = re.compile(r"\bchflags\b.*\bnorestricted\b|\bxattr\b.*com\.apple\.rootless|\bcsrutil\b")
WORLD_RE = re.compile(r"\bchmod\s+(?:-\w+\s+)*(?:0?[0-7]?777|0?[0-7]?666|[ugo]*[ao][ugo]*\+[rwx]*w[rwx]*)\b")
RELATIVE_RE = re.compile(r"^\s*(?:source|\.)\s+[\"']?(?![/$\"'~])[\w.-]+")

Check = Tuple[str, str, str, Callable[[str], Optional[str]]]


def code_lines(text: str) -> Iterator[Tuple[int, str]]:
    """Lines that run: comments dropped, backslash continuations joined."""
    pending, start = "", 0
    for n, line in enumerate(text.splitlines(), 1):
        if not pending:
            start = n
        line = pending + line
        if line.endswith("\\"):
            pending = line[:-1] + " "
            continue
        pending = ""
        if line.strip() and not line.lstrip().startswith("#"):
            yield start, line
    if pending:
        yield start, pending


def lint(text: str, installer: bool = True) -> List[Dict[str, Any]]:
    """Known mistakes in a script that runs as root. ``installer`` adds the ones about Installer's
    environment and target volume, which do not apply to a script launchd runs."""
    out: List[Dict[str, Any]] = []

    def add(kind, severity, line, issue, code):
        out.append({"kind": kind, "severity": severity, "line": line, "issue": issue, "code": code.strip()[:300]})

    assigned = set(re.findall(r"^\s*(?:export\s+|local\s+)?(\w+)=", text, re.M))
    for n, line in code_lines(text):
        m = TMP_RE.search(line)
        if m and "mktemp" not in line and "XXX" not in m.group(0):
            if RUNS_RE.search(line):
                add("tmp-path", "high", n, "runs %s from a folder everyone can write" % m.group(0), line)
            elif WRITES_RE.search(line):
                add("tmp-path", "high", n, "writes to the fixed path %s, which can be a planted symlink" % m.group(0), line)
            else:
                add("tmp-path", "low", n, "uses the fixed path %s in a folder everyone can write" % m.group(0), line)
        if WORLD_RE.search(line):
            add("world-writable", "medium", n, "makes a file or folder writable by everyone", line)
        if RELATIVE_RE.search(line):
            add("relative-path", "low", n, "loads a script by relative path", line)
        if not installer:
            continue
        env = [v for v in ENV_RE.findall(line) if v not in assigned]
        if env:
            danger = bool(ENV_DANGER_RE.search(line))
            add("environment", "high" if danger else "low", n,
                "trusts $%s, which comes from whoever started the installation%s"
                % (env[0], ", in a command that runs as root" if danger else ""), line)
        if TARGET_RUN_RE.search(line):
            add("target-volume", "high", n, "runs a program from the target volume, which can be the attacker's disk", line)
        if APP_RUN_RE.search(line):
            add("app-bundle", "medium", n, "runs a program from inside an app in /Applications, whose name may be taken "
                "before the installation", line)
        if SIP_RE.search(line):
            add("sip-change", "medium", n, "changes SIP protection: check where the path comes from", line)
    return out


def _script(package: str, name: str, data: bytes, named: bool = False) -> Optional[Script]:
    if b"\x00" in data[:4096] or len(data) > MAX_SCRIPT:
        return None
    base = os.path.basename(name)
    if not (named or base in ENTRY_SCRIPTS or data[:2] == b"#!" or base.endswith((".sh", ".zsh", ".bash", ".command"))):
        return None
    return Script(package, name, data.decode("utf-8", "replace"),
                  named or base in ENTRY_SCRIPTS)


# --------------------------------------------------------------------------
# Does a script of an Apple-signed package keep the SIP right?
# --------------------------------------------------------------------------
PACKAGEKIT = "/System/Library/PrivateFrameworks/PackageKit.framework/Resources"


@dataclass
class SipRules:
    """PackageKit's own lists of the scripts that must run without the SIP right, on the macOS they come from."""
    prefixes: List[str]
    actions: List[Dict[str, Any]]


def load_sip_rules(folder: str = PACKAGEKIT) -> Optional[SipRules]:
    try:
        with open(os.path.join(folder, "InstallScriptTries.plist"), "rb") as fh:
            prefixes = plistlib.load(fh)["DropSIP"]
        with open(os.path.join(folder, "InstallScriptActions.plist"), "rb") as fh:
            actions = plistlib.load(fh)
        if not isinstance(prefixes, list) or not isinstance(actions, list):
            return None
        for a in actions:
            for r in a.get("ComponentPackageIdentifiersRegex") or []:
                re.compile(r)
        return SipRules([str(p) for p in prefixes], actions)
    except Exception:  # not macOS, or a layout we do not know: the answer is "unknown"
        return None


def keeps_sip(identifier: str, phase: str, files: Iterable[str], prohibited: bool, rules: Optional[SipRules]) -> str:
    """``phase``: preinstall, postinstall... ``files``: every path in the Scripts folder. PackageKit decides for each script, not for the component."""
    if prohibited:
        return "no (PackageInfo prohibits it)"
    if rules is None:
        return "unknown (PackageKit's lists are not on this system)"
    if not identifier:
        return "unknown (no component identifier)"
    if identifier.startswith(tuple(rules.prefixes)):
        return "no (identifier listed by PackageKit)"
    files = set(files)
    for a in rules.actions:
        if phase not in (a.get("ScriptTypes") or []) or not (a.get("DropSIP") or a.get("Skip")):
            continue
        if not any(re.search(r, identifier, re.M) for r in a.get("ComponentPackageIdentifiersRegex") or []):
            continue
        where = str(a.get("RelativePath") or "")
        if a.get("RelativePathTransformation"):
            where = where.replace("%@", phase)
        if where and os.path.normpath(where) in files:
            return "no (PackageKit %s because of %s)" % ("skips it" if a.get("Skip") else "drops it", where)
    return "yes"


# --------------------------------------------------------------------------
# Packages
# --------------------------------------------------------------------------
def _signer(toc: ElementTree.Element) -> Tuple[str, bool]:
    names: List[str] = []
    for el in toc.iter():
        if el.tag.rsplit("}", 1)[-1] == "X509Certificate" and el.text:
            try:
                names += _extract_cns(base64.b64decode("".join(el.text.split())))
            except (ValueError, binascii.Error):
                continue
    leaf = next((n for n in names if "Authority" not in n and "Root CA" not in n), names[0] if names else "")
    third_party = any("Developer ID" in n or "3rd Party" in n for n in names)
    return leaf, bool(names) and not third_party and any(n.startswith("Apple") for n in names)


def _named_scripts(info: ElementTree.Element) -> Dict[str, str]:
    """Script -> phase, for those PackageInfo names: <scripts><postinstall file="./other.sh"/></scripts>."""
    return {os.path.normpath(str(el.get("file"))): el.tag for s in info.iter("scripts") for el in s.iter()
            if el.get("file")}


def read_flat(path: str, sip_rules: Optional[SipRules] = None) -> Package:
    pkg = Package(path)
    with open(path, "rb") as fh:
        toc, heap = _xar_toc(fh)
        pkg.signer, pkg.apple_signed = _signer(toc)
        files = dict(_xar_files(toc))
        ids: Dict[str, str] = {}
        prohibited: Dict[str, bool] = {}
        named: Dict[str, Dict[str, str]] = {}
        for name, f in files.items():
            if os.path.basename(name) != "PackageInfo":
                continue
            folder = os.path.dirname(name)
            try:
                raw = _xar_read(fh, heap, f, MAX_SCRIPT)
                if b"<!ENTITY" in raw:
                    raise PkgError("PackageInfo declares entities")
                info = ElementTree.fromstring(raw)
            except (PkgError, ElementTree.ParseError, zlib.error) as exc:
                pkg.warnings.append("%s: %s" % (name, exc))
                continue
            ids[folder] = info.get("identifier", "")
            named[folder] = _named_scripts(info)
            prohibited[folder] = any(str(s.get("prohibitSystemIntegrityProtection")).lower() in ("true", "yes", "1")
                                     for s in info.iter("scripts"))
            pkg.components.append({"folder": folder, "identifier": info.get("identifier", ""),
                                   "version": info.get("version", ""), "auth": info.get("auth", "")})
        for name, f in files.items():
            if os.path.basename(name) != "Scripts" or f.findtext("type") == "directory":
                continue
            folder = os.path.dirname(name)
            owner = ids.get(folder) or folder or os.path.basename(path)
            inside: List[str] = []
            phases = named.get(folder, {})
            try:
                for entry, data in _unpack_scripts(_xar_read(fh, heap, f, MAX_SCRIPTS)):
                    entry = os.path.normpath(entry)
                    _add(pkg, owner, entry, data, entry in phases)
                    inside.append(entry)
            except (PkgError, OSError, EOFError, zlib.error) as exc:
                pkg.warnings.append("%s: %s" % (name, exc))
                continue
            for s in sorted(set(inside) & (ENTRY_SCRIPTS | set(phases))) if pkg.apple_signed else ():
                key = "%s/%s" % (owner, s)
                if key in pkg.keeps_sip:  # two components with the same identifier
                    key = "%s (%s)" % (key, folder)
                pkg.keeps_sip[key] = keeps_sip(ids.get(folder, ""), phases.get(s, s), inside,
                                               prohibited.get(folder, False), sip_rules)
    return _finish(pkg)


def read_folder(path: str) -> Package:
    """An expanded package (`pkgutil --expand`) or an old bundle package."""
    pkg = Package(path)
    for d, dirs, names in os.walk(path):
        dirs.sort()
        in_scripts = "/Scripts" in d[len(path):] or d.endswith("/Contents/Resources") or os.path.basename(path) == "Scripts"
        for n in sorted(names):
            p = os.path.join(d, n)
            if not (in_scripts or n in ENTRY_SCRIPTS) or os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                if os.path.getsize(p) > MAX_SCRIPT:
                    continue
                with open(p, "rb") as fh:
                    _add(pkg, os.path.basename(path), os.path.relpath(p, path), fh.read())
            except OSError as exc:
                pkg.warnings.append("%s: %s" % (p, exc))
    return _finish(pkg)


def _add(pkg: Package, owner: str, name: str, data: bytes, named: bool = False) -> None:
    name = name[2:] if name.startswith("./") else name
    s = _script(owner, name, data, named)
    if s:
        pkg.scripts.append(s)
    elif data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        pkg.binaries.append("%s/%s" % (owner, name))


def _finish(pkg: Package) -> Package:
    for s in pkg.scripts:
        for i in lint(s.text):
            pkg.issues.append(dict(i, script="%s/%s" % (s.package, s.name), entry=s.entry))
    pkg.issues.sort(key=lambda i: (SEVERITIES.index(i["severity"]), not i["entry"], i["script"], i["line"]))
    return pkg


def find_packages(paths: List[str]) -> Iterator[str]:
    """Packages among ``paths``; folders are searched, except those that are a package themselves."""
    for p in paths:
        if os.path.isfile(p) or p.rstrip("/").endswith((".pkg", ".mpkg")) or os.path.isdir(os.path.join(p, "Scripts")) \
                or os.path.basename(p.rstrip("/")) == "Scripts":
            yield p
            continue
        for d, dirs, names in os.walk(p):
            inner = [x for x in sorted(dirs) if x.endswith((".pkg", ".mpkg"))]
            dirs[:] = sorted(x for x in dirs if x not in inner)
            for x in inner + sorted(n for n in names if n.endswith((".pkg", ".mpkg"))):
                yield os.path.join(d, x)


def read(path: str, sip_rules: Optional[SipRules] = None) -> Package:
    try:
        return read_folder(path.rstrip("/")) if os.path.isdir(path) else read_flat(path, sip_rules)
    except (PkgError, OSError) as exc:
        return Package(path, warnings=[str(exc)])
