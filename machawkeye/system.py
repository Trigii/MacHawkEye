"""System context collection: permissions, xattrs/ACLs, processes, TCC,
authorization DB, launchd jobs, trust caches, OS/SIP information.

Everything degrades gracefully: on Linux (tests, offline analysis of a copied
filesystem) or without Full Disk Access the scanner still works and records
what could not be collected in ``SystemContext.warnings``.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import glob
import grp
import os
import plistlib
import pwd
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional, Set, Tuple

IS_MACOS = sys.platform == "darwin"

# --------------------------------------------------------------------------
# Identity of the attacker we model (the unprivileged user)
# --------------------------------------------------------------------------
ADMIN_GID = 80  # macOS "admin" group


@dataclass
class Principal:
    uid: int
    gids: Set[int]
    name: str
    base: str = "/"  # folder checks start below this one: the root of a copied filesystem being analysed

    @classmethod
    def current(cls) -> "Principal":
        """The user we evaluate writability for.

        When run with sudo we model the *invoking* user (SUDO_UID), because the
        question is "what can a normal user tamper with", not root.
        """
        uid = os.getuid()
        if uid == 0 and os.environ.get("SUDO_UID"):
            uid = int(os.environ["SUDO_UID"])
        try:
            pw = pwd.getpwuid(uid)
            name, gid = pw.pw_name, pw.pw_gid
            gids = set(os.getgrouplist(name, gid))
        except (KeyError, OSError):
            name, gids = str(uid), {os.getgid()}
        return cls(uid, gids, name)

    @classmethod
    def for_uid(cls, uid: int) -> "Principal":
        try:
            pw = pwd.getpwuid(uid)
            return cls(uid, set(os.getgrouplist(pw.pw_name, pw.pw_gid)), pw.pw_name)
        except KeyError:
            return cls(uid, {20}, "uid%d" % uid)  # 20 = staff on macOS


def without_admin(who: Principal) -> Principal:
    """The same user outside the admin group: what a standard account could do."""
    return replace(who, gids=set(who.gids) - {ADMIN_GID})


def _mode_allows_write(st: os.stat_result, who: Principal) -> bool:
    if who.uid == 0:
        return True
    if st.st_uid == who.uid:
        return bool(st.st_mode & stat.S_IWUSR)
    if st.st_gid in who.gids:
        return bool(st.st_mode & stat.S_IWGRP)
    return bool(st.st_mode & stat.S_IWOTH)


def _acl_allows_search(path: str, who: Principal) -> bool:
    for line in get_acl(path).splitlines():
        part = line.split(":")  # tag:uuid:name:id:allow[,flags]:perm,perm
        if len(part) < 6 or not part[4].startswith("allow"):
            continue
        ids = {who.uid} if part[0] == "user" else who.gids
        if part[3] in {str(i) for i in ids} and {"search", "execute"} & set(part[5].split(",")):
            return True
    return False


def _can_enter(path: str, st: os.stat_result, who: Principal) -> bool:
    """Search permission on a folder. Its owner counts even without the bit: they can chmod it back."""
    if who.uid in (0, st.st_uid):
        return True
    bit = stat.S_IXGRP if st.st_gid in who.gids else stat.S_IXOTH
    return bool(st.st_mode & bit) or _acl_allows_search(path, who)


def _parents(path: str, base: str) -> List[str]:
    """Folders above ``path``, outermost first, without ``base`` and what is above it."""
    base, out = base.rstrip("/"), []
    p = os.path.dirname(path)
    while p not in ("", "/", base):
        out.append(p)
        p = os.path.dirname(p)
    return out[::-1] if p == base or not base else []


def can_reach(path: str, who: Principal) -> bool:
    """Can ``who`` get to ``path`` at all? A 0666 file inside somebody else's 0700 folder is out of
    reach, whatever its own mode says. A locked folder does not count when ``who`` can swap it, or a
    folder above it, for one of their own."""
    if who.uid == 0:
        return True
    path = os.path.abspath(path)
    real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    for chain, base in {(path, who.base), (real, os.path.realpath(who.base))}:
        for d in _parents(chain, base):
            if _swappable(d, who):
                break
            try:
                st = os.stat(d)
            except OSError:
                break  # does not exist yet: nothing locked from here down
            if not _can_enter(d, st, who):
                return False
    return True


def can_write_file(path: str, who: Principal) -> Tuple[bool, str]:
    """Can ``who`` modify or replace ``path``? Returns (bool, reason)."""
    ok, why = _writable(path, who)
    return (True, why) if ok and can_reach(path, who) else (False, "")


def _writable(path: str, who: Principal) -> Tuple[bool, str]:
    """:func:`can_write_file` judged only by the entry and its folder, not by the way there."""
    try:
        st = os.lstat(path)
    except OSError:
        return False, ""
    if stat.S_ISLNK(st.st_mode):
        # a symlink's own mode bits (usually 0777/0755) grant nothing: what counts is the target's
        # mode, or being able to swap the link through its parent directory (checked below)
        try:
            if _mode_allows_write(os.stat(path), who):
                return True, "symlink target writable"
        except OSError:
            pass
    elif _mode_allows_write(st, who):
        return True, "file writable"
    parent = os.path.dirname(path) or "/"
    return (True, "parent dir writable (%s)" % parent) if _swappable(path, who) else (False, "")


def can_swap_entry(path: str, who: Principal) -> Tuple[bool, str]:
    """Can ``who`` delete/rename the existing entry ``path`` itself (a file, or a symlink and not its
    target) and put something else there? Needs a writable parent, and ownership if it is sticky."""
    if _swappable(path, who) and can_reach(path, who):
        return True, "parent dir writable (%s)" % (os.path.dirname(path) or "/")
    return False, ""


def _swappable(path: str, who: Principal) -> bool:
    parent = os.path.dirname(path) or "/"
    try:
        st, pst = os.lstat(path), os.stat(parent)
    except OSError:
        return False
    if not _mode_allows_write(pst, who) or not _can_enter(parent, pst, who):
        return False
    return not pst.st_mode & stat.S_ISVTX or who.uid in (0, st.st_uid)


def swappable_ancestor(path: str, who: Principal) -> str:
    """The outermost folder above ``path`` that ``who`` can move away and replace, or "". A root-owned file is
    still theirs to replace when a folder above it (say a whole .app bundle) can be swapped."""
    path = os.path.abspath(path)
    for d in _parents(path, who.base):
        if os.path.lexists(d) and _swappable(d, who) and can_reach(d, who):
            return d
    return ""


def can_create(path: str, who: Principal) -> Tuple[bool, str]:
    """Can ``who`` create ``path`` (it does not exist)?

    Walks up to the closest existing ancestor; if that one is writable the user
    can create the missing directories + file.
    """
    p = os.path.dirname(path)
    while p and p != "/":
        if os.path.lexists(p):
            try:
                st = os.stat(p)
            except OSError:
                return False, ""
            if (stat.S_ISDIR(st.st_mode) and _mode_allows_write(st, who) and _can_enter(p, st, who)
                    and can_reach(p, who)):
                return True, "writable ancestor %s" % p
            # an existing non-writable dir: could the user replace it?
            ok, why = can_write_file(p, who)
            if ok:
                return True, "can replace ancestor %s (%s)" % (p, why)
            return False, ""
        p = os.path.dirname(p)
    return False, ""


# --------------------------------------------------------------------------
# libc helpers (macOS only, best effort)
# --------------------------------------------------------------------------
_libc = None
_libsystem_dyld = None
if IS_MACOS:
    try:
        _libc = ctypes.CDLL(ctypes.util.find_library("c") or "/usr/lib/libSystem.B.dylib", use_errno=True)
    except OSError:
        _libc = None


def list_xattrs(path: str) -> List[str]:
    if hasattr(os, "listxattr"):
        try:
            return list(os.listxattr(path, follow_symlinks=False))
        except OSError:
            return []
    if not _libc:
        return []
    try:
        fn = _libc.listxattr
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
        fn.restype = ctypes.c_ssize_t
        bpath = os.fsencode(path)
        size = fn(bpath, None, 0, 0x0001)  # XATTR_NOFOLLOW
        if size <= 0:
            return []
        buf = ctypes.create_string_buffer(size)
        size = fn(bpath, buf, size, 0x0001)
        if size <= 0:
            return []
        return [x.decode("utf-8", "replace") for x in buf.raw[:size].split(b"\x00") if x]
    except Exception:
        return []


def get_acl(path: str) -> str:
    if not _libc:
        return ""
    try:
        acl_get_file = _libc.acl_get_file
        acl_get_file.argtypes = [ctypes.c_char_p, ctypes.c_int]
        acl_get_file.restype = ctypes.c_void_p
        acl_to_text = _libc.acl_to_text
        acl_to_text.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ssize_t)]
        acl_to_text.restype = ctypes.c_void_p
        acl_free = _libc.acl_free
        acl_free.argtypes = [ctypes.c_void_p]
        acl = acl_get_file(os.fsencode(path), 0x00000100)  # ACL_TYPE_EXTENDED
        if not acl:
            return ""
        ln = ctypes.c_ssize_t()
        txt = acl_to_text(acl, ctypes.byref(ln))
        out = ctypes.string_at(txt).decode("utf-8", "replace") if txt else ""
        if txt:
            acl_free(txt)
        acl_free(acl)
        return out.strip()
    except Exception:
        return ""


_preflight = None


def in_shared_cache(path: str, live: bool = True) -> bool:
    """Is ``path`` loadable although absent on disk (dyld shared cache)?"""
    global _preflight
    if IS_MACOS and live:
        try:
            if _preflight is None:
                _preflight = ctypes.CDLL(None).dlopen_preflight
                _preflight.argtypes = [ctypes.c_char_p]
                _preflight.restype = ctypes.c_bool
            return bool(_preflight(os.fsencode(path)))
        except Exception:
            pass
    # heuristic off-macOS / on failure: system library locations live in the cache
    return path.startswith(("/usr/lib/", "/System/Library/", "/System/iOSSupport/"))


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
def run(cmd: List[str], timeout: int = 30) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def os_info() -> Dict[str, str]:
    info = {"platform": sys.platform, "python": sys.version.split()[0]}
    if IS_MACOS:
        for key, flag in (("product", "-productName"), ("version", "-productVersion"), ("build", "-buildVersion")):
            info[key] = run(["sw_vers", flag]).strip()
        info["sip"] = run(["csrutil", "status"]).strip()
        info["authenticated_root"] = run(["csrutil", "authenticated-root", "status"]).strip()
        info["gatekeeper"] = run(["spctl", "--status"]).strip()
        info["arch"] = run(["uname", "-m"]).strip()
    else:
        info["version"] = os.uname().release
        info["arch"] = os.uname().machine
    return info


def running_processes() -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    text = run(["ps", "-axww", "-o", "pid=,user=,comm="])
    for line in text.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) != 3 or not parts[0].isdigit():
            continue
        pid, user, comm = parts
        if not comm.startswith("/"):
            continue
        out.setdefault(os.path.realpath(comm), []).append({"pid": int(pid), "user": user})
    return out


# --------------------------------------------------------------------------
# TCC
# --------------------------------------------------------------------------
def rooted(sysroot: str, path: str) -> str:
    """Map an absolute path of the target system into the scanned filesystem."""
    if not sysroot or sysroot == "/" or not path.startswith("/") or path.startswith(sysroot.rstrip("/") + "/"):
        return path
    return os.path.join(sysroot, path.lstrip("/"))


def _homes(sysroot: str) -> List[str]:
    if sysroot and sysroot != "/":
        users = os.path.join(sysroot, "Users")
        return [os.path.join(users, u) for u in sorted(os.listdir(users))] if os.path.isdir(users) else []
    home = os.path.expanduser("~")
    if os.getuid() == 0 and os.environ.get("SUDO_USER"):
        try:
            home = pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir
        except KeyError:
            pass
    return [home]


# macOS 27 moved the per-user database here, out of reach even with Full Disk Access (an offline
# image or a Mac with SIP off can still read it)
PROTECTED_TCC = "/private/var/containers/Data/ProtectedSystem/*/Data/Library/Application Support/com.apple.TCC/TCC.db"


def default_tcc_dbs(sysroot: str = "/") -> List[Tuple[str, str]]:
    out = [(os.path.join(h, "Library/Application Support/com.apple.TCC/TCC.db"), "user") for h in _homes(sysroot)]
    out += [(p, "user") for p in sorted(glob.glob(rooted(sysroot, PROTECTED_TCC)))]
    out.append((rooted(sysroot, "/Library/Application Support/com.apple.TCC/TCC.db"), "system"))
    return out


def _ro_connect(path: str) -> sqlite3.Connection:
    uri = "file:%s?mode=ro&immutable=1" % path.replace("?", "%3f")
    return sqlite3.connect(uri, uri=True, timeout=2)


def read_tcc(dbs: List[Tuple[str, str]], warnings: List[str],
             unread: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Rows of every TCC database; ``unread`` collects the scopes whose grants stay unknown."""
    rows: List[Dict[str, Any]] = []
    unread = [] if unread is None else unread
    read = set()
    for path, scope in dbs:
        try:
            os.stat(path)  # without Full Disk Access even this is refused, and exists() would say "missing"
            con = _ro_connect(path)
            cols = {r[1] for r in con.execute("PRAGMA table_info(access)")}
            if not cols:
                raise sqlite3.DatabaseError("no access table")
            val = "auth_value" if "auth_value" in cols else "allowed"
            ind = "indirect_object_identifier" if "indirect_object_identifier" in cols else "''"
            q = "SELECT service, client, client_type, %s, %s FROM access" % (val, ind)
            for service, client, ctype, auth, indirect in con.execute(q):
                rows.append({"service": service, "client": client, "client_type": int(ctype or 0),
                             "auth_value": int(auth or 0), "indirect": indirect or "", "db": scope})
            con.close()
            read.add(scope)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (sqlite3.Error, OSError) as exc:
            unread.append(scope)
            warnings.append("TCC %s db not readable (%s). Give the terminal Full Disk Access "
                            "or pass a readable copy with --tcc-db." % (scope, exc))
    if any(scope == "user" for _, scope in dbs) and "user" not in read and "user" not in unread:
        unread.append("user")
        warnings.append("TCC user db not found where macOS 26 and older keep it. macOS 27 stores it in a protected "
                        "folder that Full Disk Access does not open, so what each app was granted is unknown. "
                        "See System Settings > Privacy & Security, or pass a copy with --tcc-db.")
    return rows


def tcc_granted(rows: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """client (bundle id or path) -> granted rows (auth_value >= 2 or legacy allowed=1)."""
    out: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        if r["auth_value"] >= 2 or (r["auth_value"] == 1 and r.get("legacy")):
            out.setdefault(r["client"], []).append(r)
    return out


# --------------------------------------------------------------------------
# Authorization DB
# --------------------------------------------------------------------------
WEAK_AUTH_CLASSES = {"allow"}
WEAK_AUTH_GROUPS = {"everyone", "staff"}


def read_auth_db(path: Optional[str], warnings: List[str]) -> List[Dict[str, Any]]:
    path = path or "/var/db/auth.db"
    if not os.path.exists(path):
        return []
    try:
        con = _ro_connect(path)
        cols = {r[1] for r in con.execute("PRAGMA table_info(rules)")}
        sel = ["name", "class" if "class" in cols else "''", '"group"' if "group" in cols else "''",
               "comment" if "comment" in cols else "''", "shared" if "shared" in cols else "0"]
        rules = []
        for name, cls, group, comment, shared in con.execute("SELECT %s FROM rules" % ", ".join(sel)):
            rules.append({"name": name, "class": cls or "", "group": group or "",
                          "comment": comment or "", "shared": shared})
        con.close()
        return rules
    except (sqlite3.Error, OSError) as exc:
        warnings.append("auth.db not readable (%s). Run with sudo or pass --auth-db copy." % exc)
        return []


# --------------------------------------------------------------------------
# launchd
# --------------------------------------------------------------------------
def launchd_dirs(sysroot: str = "/") -> List[Tuple[str, str]]:
    out = [
        (rooted(sysroot, "/System/Library/LaunchDaemons"), "system-daemon"),
        (rooted(sysroot, "/Library/LaunchDaemons"), "daemon"),
        (rooted(sysroot, "/System/Library/LaunchAgents"), "system-agent"),
        (rooted(sysroot, "/Library/LaunchAgents"), "agent"),
    ]
    out += [(os.path.join(h, "Library/LaunchAgents"), "user-agent") for h in _homes(sysroot)]
    return out


def _pinned_by(constraint: Any) -> str:
    """The fact that ties a launchd SpawnConstraint to one vendor or one build, or "" if nothing does."""
    if not isinstance(constraint, dict):
        return ""
    for key in ("team-identifier", "cdhash"):
        if constraint.get(key):
            return key
    # $and / $and-array need every part; any other operator could be met without the pinned one
    for op in ("$and", "$and-array"):
        parts = constraint.get(op)
        parts = parts if isinstance(parts, list) else [parts]
        for p in parts:
            found = _pinned_by(p[-1] if isinstance(p, list) and p else p)
            if found:
                return found
    return ""


def parse_launchd_plist(path: str, domain: str, who: Principal, bundle: str = "",
                        sysroot: str = "/") -> Optional[Dict[str, Any]]:
    try:
        with open(path, "rb") as fh:
            pl = plistlib.load(fh)
    except Exception:
        return None
    if not isinstance(pl, dict):
        return None
    args = pl.get("ProgramArguments") or []
    if not isinstance(args, list):
        args = [str(args)]
    args = [str(a) for a in args]
    program = str(pl.get("Program") or (args[0] if args else ""))
    if not program and pl.get("BundleProgram") and bundle:
        program = os.path.join(bundle, str(pl["BundleProgram"]))
    program = rooted(sysroot, program)
    is_daemon = "daemon" in domain
    user = pl.get("UserName") or ("root" if is_daemon else "(console user)")
    mach = pl.get("MachServices") or {}
    mach_names = list(mach.keys()) if isinstance(mach, dict) else []
    plist_w, plist_why = can_write_file(path, who)
    prog_w, prog_why = (can_write_file(program, who) if program and os.path.exists(program)
                        else (False, ""))
    prog_create = (False, "")
    if program and program.startswith("/") and not os.path.exists(program):
        prog_create = can_create(program, who)
    # a daemon that runs from inside an app bundle: who could swap that bundle for their own?
    app_swap: Dict[str, Any] = {}
    if is_daemon and not bundle and "/Applications/" in program and ".app/" in program and os.path.exists(program):
        app = program[:program.index(".app/") + 4]
        std, adm = swappable_ancestor(program, without_admin(who)), swappable_ancestor(program, who)
        app_swap = {"app": app, "ancestor": std or adm, "by": "any user" if std else "admin user" if adm else ""}
    writable_args = []
    for a in args[1:]:
        ra = rooted(sysroot, a)
        if a.startswith("/") and os.path.isfile(ra):
            ok, why = can_write_file(ra, who)
            if ok:
                writable_args.append({"path": ra, "why": why})
    return {
        "label": str(pl.get("Label", os.path.basename(path))),
        "plist_path": path,
        "domain": domain,
        "program": str(program),
        "program_args": args,
        "user": str(user),
        "mach_services": mach_names,
        "run_at_load": bool(pl.get("RunAtLoad")),
        "keep_alive": bool(pl.get("KeepAlive")),
        "disabled": bool(pl.get("Disabled")),
        "plist_writable": plist_w,
        "plist_writable_reason": plist_why,
        "program_writable": prog_w,
        "program_writable_reason": prog_why,
        "program_missing_creatable": prog_create[0],
        "program_missing_reason": prog_create[1],
        "writable_args": writable_args,
        "app_swap": app_swap,
        "spawn_constraint": _pinned_by(pl.get("SpawnConstraint")),
        "bundle": bundle,
        "env": pl.get("EnvironmentVariables") or {},
        "sockets": list((pl.get("Sockets") or {}).keys()) if isinstance(pl.get("Sockets"), dict) else [],
        "socket_defs": pl["Sockets"] if isinstance(pl.get("Sockets"), dict) else {},
        # launchd opens these itself, as the job's user, before the program starts
        "output_paths": [str(pl[k]) for k in ("StandardOutPath", "StandardErrorPath") if pl.get(k)],
        "watch_paths": [str(x) for x in (pl.get("WatchPaths") or [])],
        "start_interval": int(pl["StartInterval"]) if isinstance(pl.get("StartInterval"), int) else 0,
        "start_calendar": bool(pl.get("StartCalendarInterval")),
        "launch_events": {str(k): sorted(str(n) for n in v) if isinstance(v, dict) else []
                          for k, v in (pl.get("LaunchEvents") or {}).items()} if isinstance(pl.get("LaunchEvents"), dict)
        else {},
        "start_on_mount": bool(pl.get("StartOnMount")),
        "queue_dirs": [str(x) for x in (pl.get("QueueDirectories") or [])],
    }


def discover_launchd(who: Principal, extra: List[Tuple[str, str, str]] = (),
                     sysroot: str = "/") -> List[Dict[str, Any]]:
    jobs = []
    for d, domain in launchd_dirs(sysroot):
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            if f.endswith(".plist"):
                j = parse_launchd_plist(os.path.join(d, f), domain, who, "", sysroot)
                if j:
                    jobs.append(j)
    for path, domain, bundle in extra:
        j = parse_launchd_plist(path, domain, who, bundle, sysroot)
        if j:
            jobs.append(j)
    return jobs


# --------------------------------------------------------------------------
# Trust caches (optional: needs pyimg4 + trustcache in PATH, like the legacy engine)
# --------------------------------------------------------------------------
def read_trust_caches(warnings: List[str]) -> Dict[str, int]:
    if not IS_MACOS:
        return {}
    if not (shutil.which("pyimg4") and shutil.which("trustcache")):
        warnings.append("pyimg4/trustcache not in PATH: trust cache membership not computed.")
        return {}
    out: Dict[str, int] = {}
    tmp = tempfile.mkdtemp(prefix="mhe_tc_")
    sources = glob.glob("/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/*TrustCache.img4")
    for i, src in enumerate(sources):
        im4p = os.path.join(tmp, "%d.im4p" % i)
        raw = os.path.join(tmp, "%d.data" % i)
        run(["pyimg4", "img4", "extract", "-i", src, "-p", im4p], 60)
        run(["pyimg4", "im4p", "extract", "-i", im4p, "-o", raw], 60)
        out.update(_parse_trustcache_info(run(["trustcache", "info", raw], 60)))
    olp = "/System/Library/Security/OSLaunchPolicyData"
    if os.path.exists(olp):
        raw = os.path.join(tmp, "olp.data")
        run(["pyimg4", "im4p", "extract", "-i", olp, "-o", raw], 60)
        out.update(_parse_trustcache_info(run(["trustcache", "info", raw], 60)))
    shutil.rmtree(tmp, ignore_errors=True)
    return out


def _parse_trustcache_info(text: str) -> Dict[str, int]:
    out = {}
    for line in text.splitlines():
        cols = line.split()
        if len(cols) >= 3 and len(cols[0]) >= 40:
            try:
                out[cols[0].lower()[:40]] = int(cols[-1].strip("[]"))
            except ValueError:
                out[cols[0].lower()[:40]] = 0
    return out


def owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


@dataclass
class SystemContext:
    principal: Principal
    os: Dict[str, str] = field(default_factory=dict)
    processes: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    tcc_rows: List[Dict[str, Any]] = field(default_factory=list)
    tcc: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    tcc_unread: List[str] = field(default_factory=list)  # scopes whose grants are unknown
    auth_rules: List[Dict[str, Any]] = field(default_factory=list)
    launchd: List[Dict[str, Any]] = field(default_factory=list)
    listeners: Set[Tuple[str, str, str, str]] = field(default_factory=set)  # program, protocol, port, scope
    trust_cache: Dict[str, int] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
