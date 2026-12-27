"""Filesystem activity of a binary (and its children) with Endpoint Security.

``eslogger`` (macOS 13+, root + Full Disk Access) streams exec / fork / open /
create / rename / link / unlink / truncate / write / mmap / readlink events as
JSON. We keep the ones issued by the target process tree, then flag what a
local attacker can abuse:

* a privileged process (euid 0, SIP-heritable, entitled) creating, opening for
  write, renaming or linking in a directory the attacker can write
  (``/tmp``, ``/var/tmp``, ``/Users/Shared``...) without ``O_EXCL`` /
  ``O_NOFOLLOW``: symlink / pre-creation / TOCTOU candidates;
* code (exec, mmap) loaded from attacker-writable locations;
* renames / links whose source the attacker controls.

``--probe-tmp`` turns "candidate" into "confirmed" safely: before the trace it
plants, *only on paths that do not exist and only inside world-writable temp
directories*, a symlink pointing to a canary file the tool owns (or a decoy
directory owned by the attacker). After the trigger it checks whether the
privileged process followed the link (canary touched) or wrote into the decoy
directory, then removes everything it created. Use it in a VM snapshot.
"""
from __future__ import annotations

import json
import os
import stat
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Set

from . import system

EVENTS = ["exec", "fork", "open", "create", "rename", "link", "unlink", "truncate", "write", "mmap", "readlink",
          "setflags", "setextattr", "deleteextattr", "setmode", "setowner", "setacl"]
CORE_EVENTS = ["exec", "fork", "open", "create", "rename", "unlink"]
META_OPS = ("setflags", "setextattr", "deleteextattr", "setmode", "setowner", "setacl")
SF_RESTRICTED = 0x80000
# SIP-protected roots (see /System/Library/Sandbox/rootless.conf); /usr/local and friends are excluded
PROTECTED_PREFIXES = ("/System/", "/usr/", "/bin/", "/sbin/", "/private/var/db/", "/var/db/", "/Library/Apple/",
                      "/Library/Application Support/com.apple.TCC", "/Applications/Safari.app",
                      "/private/var/containers/Data/ProtectedSystem/", "/var/containers/Data/ProtectedSystem/")
UNPROTECTED_PREFIXES = ("/usr/local/", "/System/Volumes/Data/", "/private/var/db/receipts/")
WORLD_WRITABLE = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/")

# kernel FFLAGS as reported in es_event_open_t.fflag
FREAD, FWRITE, O_APPEND, O_NOFOLLOW, O_CREAT, O_TRUNC, O_EXCL = 0x1, 0x2, 0x8, 0x100, 0x200, 0x400, 0x800
O_SYMLINK, O_NOFOLLOW_ANY = 0x200000, 0x20000000
FLAG_NAMES = [(FREAD, "READ"), (FWRITE, "WRITE"), (O_APPEND, "APPEND"), (O_NOFOLLOW, "NOFOLLOW"),
              (O_CREAT, "CREAT"), (O_TRUNC, "TRUNC"), (O_EXCL, "EXCL"), (O_SYMLINK, "SYMLINK"),
              (O_NOFOLLOW_ANY, "NOFOLLOW_ANY")]


def flag_names(fflag: int) -> List[str]:
    return [n for b, n in FLAG_NAMES if fflag & b]


def _g(d, *keys, default=None):
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k)
    return d if d is not None else default


def _file_path(f) -> str:
    return _g(f, "path", default="") if isinstance(f, dict) else ""


def _dest(ev: Dict[str, Any]) -> str:
    """create / rename destination: existing file or new_path {dir, filename}."""
    ex = _g(ev, "destination", "existing_file")
    if ex:
        return _file_path(ex)
    np_ = _g(ev, "destination", "new_path")
    if np_:
        return os.path.join(_g(np_, "dir", "path", default=""), np_.get("filename", ""))
    return ""


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------
def parse(lines: List[str], target: str, seed_pids: Optional[Set[int]] = None) -> Dict[str, Any]:
    target_real = os.path.realpath(target)
    names = {target, target_real}
    pids: Set[int] = set(seed_pids or ())
    children: List[Dict[str, Any]] = []
    parents: List[Dict[str, Any]] = []
    fs: List[Dict[str, Any]] = []
    n = 0
    for line in lines:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        n += 1
        proc = ev.get("process") or {}
        exe = _g(proc, "executable", "path", default="")
        tok = proc.get("audit_token") or {}
        pid = tok.get("pid")
        ppid = proc.get("ppid")
        e = ev.get("event") or {}
        kind = next(iter(e), "")
        body = e.get(kind) or {}
        if kind == "exec":
            tpath = _g(body, "target", "executable", "path", default="")
            tpid = _g(body, "target", "audit_token", "pid")
            if tpath in names:
                pids.add(tpid if tpid is not None else pid)
                parents.append({"parent": exe, "parent_pid": pid, "euid": _g(body, "target", "audit_token", "euid"),
                                "args": (body.get("args") or [])[:20], "ppid": ppid})
                continue
            if exe in names or pid in pids or ppid in pids:
                if tpid is not None:
                    pids.add(tpid)
                children.append({"path": tpath, "args": body.get("args") or [], "env": body.get("env") or [],
                                 "cwd": _g(body, "cwd", "path", default=""), "pid": tpid,
                                 "euid": _g(body, "target", "audit_token", "euid", default=tok.get("euid"))})
                fs.append({"op": "exec", "path": tpath, "pid": tpid, "euid": tok.get("euid"), "exe": exe})
            continue
        if kind == "fork":
            if exe in names or pid in pids:
                pids.add(_g(body, "child", "audit_token", "pid"))
            continue
        if not (exe in names or pid in pids):
            continue
        rec: Dict[str, Any] = {"op": kind, "pid": pid, "euid": tok.get("euid"), "ruid": tok.get("ruid"), "exe": exe}
        if kind == "open":
            rec["path"] = _file_path(body.get("file"))
            rec["flags"] = flag_names(int(body.get("fflag") or 0))
        elif kind == "create":
            rec["path"] = _dest(body)
            rec["new"] = body.get("destination_type") == 1
        elif kind == "rename":
            rec["source"] = _file_path(body.get("source"))
            rec["path"] = _dest(body)
        elif kind == "link":
            rec["source"] = _file_path(body.get("source"))
            rec["path"] = os.path.join(_g(body, "target_dir", "path", default=""), body.get("target_filename", ""))
        elif kind in ("unlink", "truncate", "write"):
            rec["path"] = _file_path(body.get("target"))
        elif kind in ("mmap", "readlink"):
            rec["path"] = _file_path(body.get("source"))
        elif kind in META_OPS:
            rec["path"] = _file_path(body.get("target"))
            if kind == "setflags":
                rec["value"] = body.get("flags")
            elif kind in ("setextattr", "deleteextattr"):
                rec["value"] = body.get("extattr")
            elif kind == "setmode":
                rec["value"] = oct(int(body.get("mode") or 0))
            elif kind == "setowner":
                rec["value"] = "%s:%s" % (body.get("uid"), body.get("gid"))
        else:
            continue
        if rec.get("path"):
            fs.append(rec)
    pids.discard(None)
    return {"target_pids": sorted(pids), "children": children, "parents": parents, "fs": fs, "events": n}


# --------------------------------------------------------------------------
# Assessment
# --------------------------------------------------------------------------
def attacker_writable(path: str, who: system.Principal) -> str:
    """Why the attacker can write ``path``'s bytes, or create it if missing; '' if not.

    This is content-writability: enough to poison a file the target reads or loads. It is NOT the
    same as being able to redirect the path with a symlink -- use :func:`attacker_can_replace` for
    TOCTOU / symlink-swap claims, since a world-writable *file* in a root-owned dir (``/dev/*``) is
    content-writable but cannot be swapped."""
    if not path or not path.startswith("/") or sip_blocks_write(path):
        return ""
    if os.path.lexists(path):
        ok, why = system.can_write_file(path, who)
    else:
        ok, why = system.can_create(path, who)
    if ok:
        return why
    if path.startswith(WORLD_WRITABLE):
        return "world-writable temp directory"
    return ""


def attacker_can_replace(path: str, who: system.Principal) -> str:
    """Why the attacker can swap ``path`` for a symlink or recreate it: the *parent directory* is
    writable (or the path is missing and can be created). Writing an existing file's bytes is not
    enough -- a symlink/TOCTOU swap needs control of the directory entry. '' if not."""
    if not path or not path.startswith("/") or who.uid == 0 or sip_blocks_write(path):
        return ""
    if not os.path.lexists(path):
        ok, why = system.can_create(path, who)
        return why if ok else ("world-writable temp directory" if path.startswith(WORLD_WRITABLE) else "")
    parent = os.path.dirname(path.rstrip("/")) or "/"
    ok, why = system.can_write_file(parent, who)
    if ok:
        return "parent dir writable (%s)" % why
    if path.startswith(WORLD_WRITABLE):
        return "world-writable temp directory"
    return ""


def _is_device(path: str) -> bool:
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False
    return stat.S_ISCHR(mode) or stat.S_ISBLK(mode)


def is_protected(path: str) -> bool:
    """SIP-protected (restricted flag, or a protected root)."""
    try:
        if os.lstat(path).st_flags & SF_RESTRICTED:
            return True
    except (OSError, AttributeError):
        pass
    return path.startswith(PROTECTED_PREFIXES) and not path.startswith(UNPROTECTED_PREFIXES)


def sip_blocks_write(path: str) -> bool:
    """SIP certainly stops a normal user from writing ``path``.

    Stricter than :func:`is_protected`, which rates impact by prefix: most of /private/var/db is NOT
    under SIP, so there only the restricted flag (on the path or its closest existing ancestor) counts.
    Guessing "protected" here would hide a real lead."""
    if path.startswith(("/private/var/db/", "/var/db/")):
        cur = path
        while cur and cur != "/":
            try:
                return bool(getattr(os.lstat(cur), "st_flags", 0) & SF_RESTRICTED)
            except OSError:
                cur = os.path.dirname(cur)
        return False
    return is_protected(path)


def _attacker_link(path: str, who: system.Principal) -> bool:
    """A symlink the (unprivileged) attacker planted or could plant: owned by them, or in a dir they can write.
    System links such as /var -> private/var or /tmp are root-owned in root-owned dirs and never count."""
    if who.uid == 0:
        return False
    st = os.lstat(path)
    if st.st_uid == who.uid:
        return True
    # control of the link itself, not of its target: on macOS /tmp points at a world-writable directory
    return system.can_swap_entry(path, who)[0]


def attacker_symlinks(activity: Dict[str, Any], who: system.Principal) -> Dict[str, str]:
    """Symlinks the attacker controls that appear in the trace (args, paths, log), mapped to their target.

    A path component counts when it is a symlink whose parent directory the attacker can write
    (``/Applications/Install macOS X.app -> /Library/...`` in Floro)."""
    cands = set()
    for r in activity.get("fs", []):
        cands.update(x for x in (r.get("path"), r.get("source")) if x)
    for c in activity.get("children", []) + activity.get("parents", []):
        cands.update(a for a in c.get("args", []) if isinstance(a, str) and a.startswith("/"))
    cands.update(activity.get("log_paths", []))
    out: Dict[str, str] = {}
    for p in cands:
        cur = ""
        for part in p.strip("/").split("/"):
            cur += "/" + part
            if cur in out:
                continue
            try:
                if os.path.islink(cur) and _attacker_link(cur, who):
                    out[cur] = os.path.realpath(cur)
            except OSError:
                break
    return out


def assess(activity: Dict[str, Any], who: system.Principal, privileged_process: bool) -> List[Dict[str, Any]]:
    """Flag events an unprivileged ``who`` can abuse. ``privileged_process``: SIP-heritable / entitled target."""
    out: List[Dict[str, Any]] = []
    seen = set()
    links = attacker_symlinks(activity, who)
    standard = system.without_admin(who)
    for r in activity.get("fs", []):
        op, path = r["op"], r.get("path", "")
        priv = r.get("euid") == 0 or privileged_process
        if not priv:
            continue
        why_w = attacker_writable(path, who)          # can write the file's bytes / create it
        why_r = attacker_can_replace(path, who)        # can symlink-swap / recreate the path
        issue, sev = "", ""
        real = os.path.realpath(path) if path else path  # /var -> /private/var etc.
        via = next((s for s, t in links.items() if any(x == t or x.startswith(t.rstrip("/") + "/")
                                                       for x in (path, real))
                    or path == s or path.startswith(s + "/")), "")
        if via and op in META_OPS + ("open", "create", "rename", "link", "unlink", "truncate", "write"):
            issue = "followed attacker symlink %s -> %s and did %s on %s" % (via, links[via], op, path)
            sev = "critical" if (op in META_OPS or is_protected(links[via])) else "high"
        elif op in META_OPS and is_protected(path):
            issue = "%s on SIP-protected %s%s" % (op, path, " (%s)" % r.get("value") if r.get("value") else "")
            if op in ("setmode", "setowner", "setacl"):
                # a daemon keeping its own protected files private; only a path the attacker steers makes it
                # a lead, and that is the symlink branch above. Dropping flags / xattrs stays a primitive.
                issue, sev = issue + ": routine unless you can steer the path", "low"
            else:
                sev = "high" if privileged_process else "medium"
        elif op in META_OPS and why_r:
            issue, sev = "%s on an attacker-replaceable path: plant a symlink to redirect it" % op, "high"
        elif op in ("exec", "mmap") and why_w:
            issue, sev = "loads code from an attacker-writable path", "critical"
        elif op == "open" and (why_r or why_w) and ("WRITE" in r.get("flags", []) or "CREAT" in r.get("flags", [])):
            fl = r.get("flags", [])
            if "NOFOLLOW" in fl or "NOFOLLOW_ANY" in fl:
                issue, sev = "writes in attacker-writable dir (O_NOFOLLOW set: check parent dirs / hard links)", "low"
            elif "EXCL" in fl and "CREAT" in fl:
                issue, sev = "creates with O_EXCL in attacker-writable dir (pre-create = DoS only)", "low"
            elif why_r:
                issue, sev = "opens for write without O_NOFOLLOW/O_EXCL on a replaceable path: symlink target", "high"
            else:
                # content-writable but the directory entry can't be swapped (e.g. a world-writable
                # file or device node in a root-owned dir): byte tampering, not a symlink race
                issue, sev = "writes a world-writable file it cannot symlink-swap (tamper only)", "low"
        elif op == "open" and why_w:
            fl = r.get("flags", [])
            exists = os.path.lexists(path)
            if _is_device(path):
                # /dev/random, /dev/tty...: world-writable by design, carries no planted content
                issue, sev = "opens a world-writable device node (not attacker-planted input)", "low"
            elif exists and ("NOFOLLOW" in fl or "NOFOLLOW_ANY" in fl):
                # typically an indexer reading the user's own data; the content is still theirs
                issue, sev = "reads an attacker-writable file with O_NOFOLLOW (no symlink redirect; content is attacker-controlled)", "low"
            else:
                # missing (pre-create it) or existing (edit it): the attacker picks what is read
                issue, sev = "reads a file the attacker can %s (config / input injection)" % (
                    "modify" if exists else "pre-create"), "medium"
        elif op == "create" and why_w:
            issue, sev = "creates a file in an attacker-writable dir (pre-create / symlink race)", "high"
        elif op in ("rename", "link"):
            src_w = attacker_writable(r.get("source", ""), who)
            if src_w:
                issue, sev = "%s from an attacker-controllable source to %s" % (op, path), "high"
            elif why_w:
                issue, sev = "%s into an attacker-writable dir" % op, "medium"
        elif op in ("unlink", "truncate", "write"):
            if why_r:
                issue, sev = "%s on an attacker-replaceable path (redirect via symlink)" % op, "medium"
            elif why_w:
                issue, sev = "%s on a world-writable file it cannot symlink-swap (tamper only)" % op, "low"
        elif op == "readlink" and why_r:
            # resolving a link the attacker controls; a system link to a writable dir is not that
            issue, sev = "resolves an attacker-controllable symlink", "medium"
        if issue:
            key = (op, path, issue)
            if key in seen:
                continue
            seen.add(key)
            why = why_w or why_r
            # an admin can write many root-read folders that a standard user cannot: say so, it decides impact
            admin_only = bool(why and not via and system.ADMIN_GID in who.gids and not (
                attacker_writable(path, standard) or attacker_can_replace(path, standard)))
            if admin_only:
                issue += " [only as an admin user]"
            out.append(dict(r, issue=issue, severity=sev, attacker_writable=why_w, via_symlink=via, why=why,
                            admin_only=admin_only))
    if privileged_process or any(r.get("euid") == 0 for r in activity.get("fs", [])):
        for lp in activity.get("log_paths", []):
            w = attacker_writable(lp, who)
            if w and ("log", lp) not in seen:
                seen.add(("log", lp))
                out.append({"op": "log", "path": lp, "issue": "unified log mentions an attacker-writable path "
                            "(input the process consumes?)", "severity": "medium", "attacker_writable": w})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(out, key=lambda x: order.get(x["severity"], 9))


# --------------------------------------------------------------------------
# --probe-tmp: canary symlinks / decoy dirs
# --------------------------------------------------------------------------
def probe_candidates(paths: List[str]) -> List[str]:
    """Predictable, non-existing paths inside world-writable temp dirs."""
    out = []
    for p in paths:
        p = p.split()[0].rstrip("/")
        if not p.startswith(WORLD_WRITABLE) or "XXX" in p or "%" in p or "*" in p:
            continue
        if p.count("/") < 2 or os.path.lexists(p):
            continue
        if p not in out:
            out.append(p)
    return out[:20]


def observed_decoy_candidates(activity: Dict[str, Any], who: system.Principal) -> List[str]:
    """Paths a prior trace saw the target reach that the attacker can safely redirect.

    A statically predicted temp path is often not the one the daemon really uses (mds writes under
    attacker-writable dirs we did not guess). Harvest the paths it actually touched where the
    *directory entry* is attacker-controllable and the path does not yet exist, so planting a canary
    symlink there replaces nothing and lives only in a dir the user can already write."""
    out: List[str] = []
    for r in activity.get("fs", []):
        for p in (r.get("path", ""), r.get("source", "")):
            if not p or p in out or os.path.lexists(p):
                continue
            if attacker_can_replace(p, who):
                out.append(p)
    return out[:20]


def _fingerprint(st: "os.stat_result") -> List[Any]:
    """Enough of a canary's state to tell a write/metadata change from a read."""
    return [st.st_size, st.st_mtime, st.st_mode, st.st_uid, getattr(st, "st_flags", 0)]


def _plant_ok(p: str, who: system.Principal) -> bool:
    """Safe to plant a canary symlink at ``p``: it does not exist yet, and the attacker can already
    write its directory (a world-writable temp dir, or a dir they own). Never replaces a file."""
    if not p or not p.startswith("/") or os.path.lexists(p) or "XXX" in p or "%" in p or "*" in p:
        return False
    if not system.can_reach(p, who):
        return False  # root could plant inside a locked folder, the attacker could not
    if p.startswith(WORLD_WRITABLE):
        return True
    parent = os.path.dirname(p.rstrip("/")) or "/"
    return who.uid != 0 and os.path.isdir(parent) and system.can_write_file(parent, who)[0]


def plant(paths: List[str], who: system.Principal, extra: Optional[List[str]] = None) -> Dict[str, Any]:
    """Plant one canary symlink per candidate path (plus attacker-owned decoy parent dirs).

    ``paths`` are statically predicted temp paths; ``extra`` are paths a prior trace observed the
    target reach (from :func:`observed_decoy_candidates`). Every candidate passes :func:`_plant_ok`,
    so a canary is only ever created where the user can already write and never over an existing
    file."""
    candidates = list(probe_candidates(paths))
    for p in (extra or []):
        if p not in candidates:
            candidates.append(p)
    candidates = [p for p in candidates if _plant_ok(p, who)][:20]
    canary_dir = tempfile.mkdtemp(prefix="mhe-canary-", dir="/tmp" if os.path.isdir("/tmp") else None)
    owned = os.getuid() == 0 and who.uid != 0
    planted: List[Dict[str, Any]] = []
    for i, p in enumerate(candidates):
        canary = os.path.join(canary_dir, "canary-%d" % i)
        with open(canary, "w") as fh:
            fh.write("machawkeye canary for %s\n" % p)
        if owned:
            os.chown(canary, who.uid, -1)
        entry: Dict[str, Any] = {"path": p, "canary": canary, "canary_stat": _fingerprint(os.stat(canary)),
                                 "decoy_dirs": []}
        tmproot = next((w for w in WORLD_WRITABLE if p.startswith(w)), None)
        try:
            if tmproot:  # build the attacker-owned decoy directories leading to the temp path
                cur = tmproot.rstrip("/")
                for part in p[len(cur) + 1:].split("/")[:-1]:
                    cur = os.path.join(cur, part)
                    if not os.path.lexists(cur):
                        os.mkdir(cur, 0o755)
                        entry["decoy_dirs"].append(cur)
                        if owned:
                            os.lchown(cur, who.uid, -1)
            # an observed path's parent already exists and is attacker-writable: plant directly
            os.symlink(canary, p)
            if owned:
                os.lchown(p, who.uid, -1)
        except OSError as exc:
            entry["error"] = str(exc)
        planted.append(entry)
    if owned:
        try:
            os.chown(canary_dir, who.uid, -1)
        except OSError:
            pass
    return {"canary_dir": canary_dir, "planted": planted}


def check_and_cleanup(state: Dict[str, Any], activity: Dict[str, Any], who: system.Principal) -> List[Dict[str, Any]]:
    touched = {r.get("path") for r in activity.get("fs", [])} | {r.get("source") for r in activity.get("fs", [])}
    results = []
    for pl in state["planted"]:
        res: Dict[str, Any] = {"path": pl["path"], "planted": "error" not in pl, "error": pl.get("error", "")}
        if "error" not in pl:
            before = pl["canary_stat"]
            wrote = meta = False
            try:
                now = _fingerprint(os.stat(pl["canary"]))
                wrote = now[:2] != before[:2]      # size / mtime -> content written through the link
                meta = now[2:] != before[2:]        # mode / owner / flags -> metadata changed
            except OSError:
                wrote = True  # the canary was replaced or removed through the link
            res["canary_modified"] = wrote or meta
            res["wrote_through_link"] = wrote
            res["metadata_changed_through_link"] = meta
            res["process_touched_path"] = pl["path"] in touched or pl["canary"] in touched
            res["followed_symlink"] = pl["canary"] in touched or wrote or meta
            # followed but only read: not a write/metadata primitive on its own
            res["read_only"] = res["followed_symlink"] and not (wrote or meta)
            foreign = []
            for d in pl["decoy_dirs"][:1]:  # the outermost decoy dir contains the others
                for dirpath, dirnames, filenames in os.walk(d):
                    for name in dirnames + filenames:
                        fp = os.path.join(dirpath, name)
                        try:
                            if fp != pl["path"] and os.lstat(fp).st_uid != who.uid:
                                foreign.append(fp)
                        except OSError:
                            pass
            res["wrote_into_decoy_dir"] = foreign
        results.append(res)
    # cleanup: everything we created (and whatever the target wrote inside our decoy dirs)
    for pl in reversed(state["planted"]):
        try:
            if os.path.islink(pl["path"]):
                os.unlink(pl["path"])
        except OSError:
            pass
        for d in reversed(pl["decoy_dirs"]):
            shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(state["canary_dir"], ignore_errors=True)
    return results


# --------------------------------------------------------------------------
# Running eslogger
# --------------------------------------------------------------------------
def _which(name: str) -> Optional[str]:
    return shutil.which(name) or ("/usr/bin/" + name if os.path.exists("/usr/bin/" + name) else None)


def _start(es: str, events: List[str]) -> subprocess.Popen:
    return subprocess.Popen([es] + events, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def supported_events(es: str) -> List[str]:
    out = subprocess.run([es, "--list-events"], capture_output=True, text=True, timeout=15).stdout.split()
    return [e for e in EVENTS if e in out] if out else CORE_EVENTS


def _log_stream(process_name: str) -> Optional[subprocess.Popen]:
    log = _which("log")
    if not log:
        return None
    pred = 'process == "%s"' % process_name.replace('"', "")
    try:
        return subprocess.Popen([log, "stream", "--style", "ndjson", "--level", "debug", "--predicate", pred],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return None


def log_paths(messages: List[str]) -> List[str]:
    """Absolute paths mentioned in unified log messages (quoted paths keep their spaces)."""
    import re
    roots = r"/(?:Applications|Library|System|Users|private|tmp|var|usr|Volumes)/"
    quoted = re.compile(r"[\'\"`]((?:%s)[^\'\"`\n]+)[\'\"`]" % roots)
    bare = re.compile(r"(?<![\w/])(%s[^\s\'\",;:)\]}>`]+)" % roots)
    out: List[str] = []
    for m in messages:
        found = quoted.findall(m)
        rest = quoted.sub(" ", m)
        found += bare.findall(rest)
        for p in found:
            p = p.rstrip(".")
            if p not in out:
                out.append(p)
    return out[:200]


def started(res: Dict[str, Any]) -> bool:
    """The trace saw the target being executed (a copy that was already running does not count)."""
    return bool(res.get("parents")) or bool(set(res.get("target_pids") or ()) - set(res.get("seed_pids") or ()))


def ran(res: Dict[str, Any]) -> bool:
    """The trace saw the target do anything at all."""
    return started(res) or bool(res.get("fs") or res.get("children"))


def empty_reason(res: Dict[str, Any]) -> str:
    """Why a trace holds no activity of the target ('' if it does). An empty trace proves nothing."""
    if res.get("fs") or res.get("children"):
        return ""
    if not res.get("events"):
        return "eslogger delivered no events at all: the trace is invalid (sudo / Full Disk Access?)"
    if started(res):
        return "the target started but no file activity of it was recorded"
    if res.get("seed_pids"):
        return ("the target was already running (pid %s) and stayed idle, so it was never started during the "
                "trace; starting a job that is already up does nothing"
                % ", ".join(str(p) for p in res["seed_pids"]))
    trig = res.get("trigger") or {}
    if trig.get("as_root") and (trig.get("error") or trig.get("rc")):
        why = (trig.get("error") or trig.get("stderr") or trig.get("stdout") or "rc %s" % trig.get("rc")).strip()
        return "the target did not run: `%s` failed (%s)" % (trig["cmd"], why.splitlines()[-1][:160])
    return "the target did not run during the trace: find a trigger"


def run_trace(target: str, seconds: int, trigger: Optional[str], who: system.Principal,
              run_as_kwargs: Dict[str, Any], probe_paths: Optional[List[str]] = None,
              dump: Optional[str] = None, events: Optional[List[str]] = None,
              with_log: bool = True, observed_paths: Optional[List[str]] = None,
              start_job: Optional[str] = None) -> Dict[str, Any]:
    """``start_job``: launchd service to start (as root, without ``-k``) if the target is not running."""
    es = _which("eslogger")
    if not (system.IS_MACOS and es):
        return {"error": "eslogger not available (macOS 13+)"}
    if os.getuid() != 0:
        return {"error": "eslogger needs root (sudo) and Full Disk Access for the terminal"}
    seed = {p["pid"] for p in system.running_processes().get(os.path.realpath(target), [])}
    if events is None:
        try:
            events = supported_events(es)
        except (OSError, subprocess.SubprocessError):
            events = CORE_EVENTS
    proc = _start(es, events)
    time.sleep(0.8)
    if proc.poll() is not None:  # older eslogger without some event names
        events = CORE_EVENTS
        proc = _start(es, events)
        time.sleep(0.8)
    lines: List[str] = []
    logp = _log_stream(os.path.basename(target)) if with_log else None
    log_lines: List[str] = []
    if logp:
        def log_reader():
            for line in logp.stdout:
                log_lines.append(line.decode("utf-8", "replace"))
        threading.Thread(target=log_reader, daemon=True).start()

    def reader():
        for line in proc.stdout:
            lines.append(line.decode("utf-8", "replace"))
    t = threading.Thread(target=reader, daemon=True)
    t.start()
    # the ES client takes a moment to subscribe: wait for the first events before triggering
    ready = time.time() + 10
    while not lines and time.time() < ready and proc.poll() is None:
        time.sleep(0.1)
    time.sleep(1.0)
    first_seen = len(lines)
    state = plant(probe_paths, who, extra=observed_paths) if (probe_paths or observed_paths) else None
    trig: Dict[str, Any] = {}
    t0 = time.time()
    if trigger:
        import shlex
        try:
            tp = subprocess.run(shlex.split(trigger), capture_output=True, text=True, timeout=max(5, seconds),
                                **run_as_kwargs)
            trig = {"cmd": trigger, "rc": tp.returncode, "stdout": tp.stdout[-500:], "stderr": tp.stderr[-500:]}
        except (OSError, subprocess.SubprocessError) as exc:
            trig = {"cmd": trigger, "error": str(exc)}
    elif start_job and not seed:
        cmd = ["launchctl", "kickstart", start_job]
        try:
            tp = subprocess.run(cmd, capture_output=True, text=True, timeout=max(5, seconds))
            trig = {"cmd": " ".join(cmd), "as_root": True, "rc": tp.returncode, "stdout": tp.stdout[-500:],
                    "stderr": tp.stderr[-500:]}
        except (OSError, subprocess.SubprocessError) as exc:
            trig = {"cmd": " ".join(cmd), "as_root": True, "error": str(exc)}
    while time.time() - t0 < seconds and proc.poll() is None:
        time.sleep(0.2)
    # SIGINT lets eslogger flush its (block-buffered, piped) stdout before exiting
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(3)
            except subprocess.TimeoutExpired:
                proc.kill()
    t.join(3)
    err = proc.stderr.read() or b"" if proc.stderr else b""
    if logp:
        logp.terminate()
        try:
            logp.wait(3)
        except subprocess.TimeoutExpired:
            logp.kill()
    if dump:
        with open(dump, "w") as fh:
            fh.writelines(lines)
    res = parse(lines, target, seed)
    res["seed_pids"] = sorted(seed)
    msgs = []
    for ll in log_lines:
        try:
            msgs.append(json.loads(ll).get("eventMessage", ""))
        except ValueError:
            continue
    res["log_messages"] = [m for m in msgs if m][:300]
    res["log_paths"] = log_paths(res["log_messages"])
    res["trigger"] = trig
    res["events_subscribed"] = events
    res["events_before_trigger"] = first_seen
    if state:
        res["probe_tmp"] = check_and_cleanup(state, res, who)
    res["eslogger_stderr"] = err.decode("utf-8", "replace")[-400:]
    if not lines and res["eslogger_stderr"].strip():
        res["error"] = "eslogger: " + res["eslogger_stderr"].strip()
    return res


def summarize_paths(activity: Dict[str, Any], limit: int = 60) -> List[Dict[str, Any]]:
    """Unique (op, path) with flags / euid, for display."""
    seen, out = set(), []
    for r in activity.get("fs", []):
        key = (r["op"], r.get("path"))
        if key in seen:
            continue
        seen.add(key)
        out.append({k: r.get(k) for k in ("op", "path", "source", "flags", "euid") if r.get(k) not in (None, [], "")})
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------------------
# Global watch: who starts what
# --------------------------------------------------------------------------
def parse_exec_tree(lines: List[str]) -> List[Dict[str, Any]]:
    """(parent image -> child image, args, euid, chain) for every exec in the stream."""
    pid_exe: Dict[int, str] = {}
    pid_parent: Dict[int, int] = {}
    obs: Dict[tuple, Dict[str, Any]] = {}
    for line in lines:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        proc = ev.get("process") or {}
        exe = _g(proc, "executable", "path", default="")
        pid = _g(proc, "audit_token", "pid")
        ppid = proc.get("ppid")
        if pid is not None:
            pid_exe.setdefault(pid, exe)
            if ppid is not None:
                pid_parent.setdefault(pid, ppid)
        e = ev.get("event") or {}
        if "fork" in e:
            cpid = _g(e["fork"], "child", "audit_token", "pid")
            if cpid is not None:
                pid_exe[cpid] = exe
                pid_parent[cpid] = pid
            continue
        if "exec" not in e:
            continue
        body = e["exec"]
        child = _g(body, "target", "executable", "path", default="")
        cpid = _g(body, "target", "audit_token", "pid", default=pid)
        # the exec'ing process image is the *previous* image of this pid (fork child = parent image)
        parent = exe
        if parent == child and ppid in pid_exe:
            parent = pid_exe[ppid]
        chain, cur, hops = [], ppid, 0
        while cur in pid_exe and hops < 6:
            chain.append(pid_exe[cur])
            cur, hops = pid_parent.get(cur), hops + 1
        args = " ".join(str(a) for a in (body.get("args") or [])[:12])[:400]
        key = (parent, child, args)
        o = obs.setdefault(key, {"parent": parent, "child": child, "args": args,
                                 "euid": _g(body, "target", "audit_token", "euid"), "chain": chain[:6], "count": 0})
        o["count"] += 1
        if cpid is not None:
            pid_exe[cpid] = child
    return list(obs.values())


def run_watch(seconds: int, dump: Optional[str] = None) -> Dict[str, Any]:
    es = _which("eslogger")
    if not (system.IS_MACOS and es):
        return {"error": "eslogger not available (macOS 13+)"}
    if os.getuid() != 0:
        return {"error": "eslogger needs root (sudo) and Full Disk Access for the terminal"}
    proc = _start(es, ["exec", "fork"])
    lines: List[str] = []

    def reader():
        for line in proc.stdout:
            lines.append(line.decode("utf-8", "replace"))
    t = threading.Thread(target=reader, daemon=True)
    t.start()
    t0 = time.time()
    try:
        while time.time() - t0 < seconds and proc.poll() is None:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    t.join(3)
    err = (proc.stderr.read() or b"").decode("utf-8", "replace") if proc.stderr else ""
    if dump:
        with open(dump, "w") as fh:
            fh.writelines(lines)
    obs = parse_exec_tree(lines)
    res = {"events": len(lines), "observations": obs, "seconds": round(time.time() - t0)}
    if not lines and err.strip():
        res["error"] = "eslogger: " + err.strip()[-300:]
    return res


def store_observations(con, obs: List[Dict[str, Any]]) -> int:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    n = 0
    for o in obs:
        if not o["parent"] or not o["child"]:
            continue
        cur = con.execute("UPDATE exec_observations SET count = count + ? WHERE parent_path=? AND child_path=? "
                          "AND args=?", (o["count"], o["parent"], o["child"], o["args"]))
        if cur.rowcount == 0:
            con.execute("INSERT INTO exec_observations VALUES (?,?,?,?,?,?,?)",
                        (o["parent"], o["child"], o["args"], o.get("euid"), json.dumps(o["chain"]), o["count"], ts))
        n += 1
    con.commit()
    return n
