"""Gatekeeper test bench: does every way of packing an app keep the quarantine mark, and does the check hold?

``build`` packs a harmless app (a script that only writes a marker file) in many containers. ``run`` marks each one
as Safari would, opens it with the program macOS uses and reads the marks of what comes out. ``--launch`` also opens
the apps: one that writes its marker ran without the user's approval. ``serve`` and ``check`` do the same with real
Safari downloads, which is what the full reward asks for.

Controls decide whether a run means anything: an unmarked app must run and a marked one must not.
Use a VM: opening the apps shows Gatekeeper dialogs, and nobody must press Open.
"""
from __future__ import annotations

import http.server
import json
import os
import plistlib
import re
import shlex
import shutil
import stat
import subprocess
import tarfile
import time
import uuid
import zipfile
from functools import partial
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from . import system

QUARANTINE = "com.apple.quarantine"
CASE_KEY = "MHECase"
MANIFEST = "manifest.json"
DEFAULT_DIR = "~/mhe-gkbench"
ARCHIVES = (".zip", ".tar", ".tgz", ".tbz", ".txz", ".gz", ".bz2", ".xz", ".cpgz", ".aar", ".dmg")
Marks = Callable[[str], List[str]]

# what each case tries, and the public bug it comes from
CASES: Dict[str, str] = {
    "zip": "plain zip",
    "zip-in-zip": "zip inside a zip",
    "zip-no-folders": "zip without entries for the folders, so the unarchiver creates the app folder itself (CVE-2024-22405)",
    "zip-link": "zip where the visible app is a link to one in a hidden folder",
    "zip-long-path": "zip with a path close to the system limit (CVE-2021-1810)",
    "zip-acl": "zip whose access list forbids writing the mark (CVE-2022-42821)",
    "zip-no-plist": "zip of an app without Info.plist, main program is a script (CVE-2021-30657)",
    "tar": "plain tar",
    "tar-gz": "gzip-compressed tar (CVE-2022-22616 was in gzip handling)",
    "tar-bz2": "bzip2-compressed tar",
    "tar-xz": "xz-compressed tar",
    "tar-gz-in-zip": "compressed tar inside a zip",
    "cpgz": "compressed cpio, made with ditto",
    "aar": "Apple Archive",
    "aar-in-zip": "Apple Archive inside a zip",
    "dmg": "disk image",
    "dmg-in-zip": "disk image inside a zip",
    "pkg": "installer package: install it by hand, then use `check /Applications`",
}


# --------------------------------------------------------------------------
# Corpus
# --------------------------------------------------------------------------
def app_name(case: str) -> str:
    return "MHE-%s.app" % case


def make_app(folder: str, case: str, marker: str, plist: bool = True) -> str:
    """An app whose only action is to create ``marker``."""
    app = os.path.join(folder, app_name(case))
    macos = os.path.join(app, "Contents", "MacOS")
    os.makedirs(macos)
    # without Info.plist, macOS looks for a program with the name of the app
    exe = "run" if plist else app_name(case)[:-4]
    if plist:
        with open(os.path.join(app, "Contents", "Info.plist"), "wb") as fh:
            plistlib.dump({"CFBundleExecutable": exe, "CFBundleIdentifier": "com.example.mhe.gkbench." + case,
                           "CFBundleName": "MHE-" + case, "CFBundlePackageType": "APPL", "CFBundleVersion": "1",
                           "LSUIElement": True, CASE_KEY: case}, fh)
    path = os.path.join(macos, exe)
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\n# MacHawkEye Gatekeeper test: writes one marker file and exits\n"
                 "/bin/date > %s\n" % shlex.quote(marker))
    os.chmod(path, 0o755)
    return app


def _files(root: str) -> Iterator[Tuple[str, str]]:
    """(absolute path, path relative to root), folders first"""
    for d, dirs, names in os.walk(root):
        dirs.sort()
        for n in dirs + sorted(names):
            p = os.path.join(d, n)
            yield p, os.path.relpath(p, root)


def _zip(src: str, out: str, prefix: str = "", folders: bool = True, links: Optional[Dict[str, str]] = None) -> None:
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, target in (links or {}).items():
            i = zipfile.ZipInfo(name)
            i.create_system, i.external_attr = 3, (stat.S_IFLNK | 0o755) << 16
            z.writestr(i, target)
        for p, rel in _files(src):
            if folders or not os.path.isdir(p):
                z.write(p, os.path.join(prefix, rel))


def _tar(src: str, out: str, mode: str) -> None:
    with tarfile.open(out, mode) as t:
        for n in sorted(os.listdir(src)):
            t.add(os.path.join(src, n), n)


def _tool(cmd: List[str]) -> None:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if p.returncode:
        raise RuntimeError("%s: %s" % (cmd[0], (p.stderr or p.stdout).strip()[:300]))


def _pack(case: str, src: str, app: str, out: str, tmp: str) -> str:
    """Pack the folder ``src`` (it holds ``app``) and return the file made."""
    f = os.path.join(out, "mhe-" + case)
    inner = os.path.join(tmp, "inner")
    os.makedirs(inner)
    if case in ("zip", "zip-no-plist"):
        _zip(src, f + ".zip")
    elif case == "zip-no-folders":
        _zip(src, f + ".zip", folders=False)
    elif case == "zip-link":
        name = os.path.basename(app)
        _zip(src, f + ".zip", prefix=".hidden", links={name: ".hidden/" + name})
    elif case == "zip-long-path":
        _zip(src, f + ".zip", prefix="/".join(c * 212 for c in "abcd"))
    elif case == "zip-acl":
        _tool(["chmod", "+a", "everyone deny writeextattr", app])
        try:
            # ditto leaves the list out of a zip, but tar stores it in an AppleDouble file: take that one
            _tool(["/usr/bin/tar", "-cf", os.path.join(inner, "a.tar"), "-C", src, os.path.basename(app)])
        finally:
            _tool(["chmod", "-N", app])
        with tarfile.open(os.path.join(inner, "a.tar")) as t:
            double = next((t.extractfile(m).read() for m in t.getmembers()
                           if m.isfile() and os.path.basename(m.name) == "._" + os.path.basename(app)), b"")
        if b"com.apple.acl.text" not in double:
            raise RuntimeError("tar did not store the access list")
        _zip(src, f + ".zip")
        with zipfile.ZipFile(f + ".zip", "a") as z:
            z.writestr("__MACOSX/._" + os.path.basename(app), double)
    elif case.startswith("tar") and not case.endswith("-in-zip"):
        comp = case[4:]
        _tar(src, f + ".tar" + ("." + comp if comp else ""), "w:" + comp)
    elif case == "cpgz":
        _tool(["ditto", "-c", "-z", "--keepParent", app, f + ".cpgz"])
    elif case == "aar":
        _tool(["aa", "archive", "-d", src, "-o", f + ".aar"])
    elif case == "dmg":
        _tool(["hdiutil", "create", "-quiet", "-ov", "-format", "UDZO", "-volname", "mhe-" + uuid.uuid4().hex[:8],
               "-srcfolder", src, f + ".dmg"])
    elif case == "pkg":
        _tool(["pkgbuild", "--quiet", "--component", app, "--install-location", "/Applications", f + ".pkg"])
    elif case.endswith("-in-zip"):
        sub = os.path.join(tmp, "sub")
        os.makedirs(sub)
        _pack(case[:-len("-in-zip")], src, app, inner, sub)
        _zip(inner, f + ".zip")
    else:
        raise ValueError(case)
    return next(os.path.join(out, n) for n in os.listdir(out) if n.startswith("mhe-%s." % case))


def build(folder: str, cases: Optional[List[str]] = None) -> Dict[str, Any]:
    """Write the corpus and its manifest. Only a folder that is empty or holds an earlier corpus is reused."""
    folder = os.path.abspath(os.path.expanduser(folder))
    if os.path.isdir(folder) and os.listdir(folder):
        if not os.path.isfile(os.path.join(folder, MANIFEST)):
            raise ValueError("%s is not empty and holds no earlier test: choose another folder" % folder)
        for n in ("corpus", "work", "markers", MANIFEST):
            _remove(os.path.join(folder, n))
    corpus, markers, work = (os.path.join(folder, n) for n in ("corpus", "markers", "work"))
    for d in (corpus, markers, work):
        os.makedirs(d)
    m: Dict[str, Any] = {"folder": folder, "os": system.os_info(), "cases": {}, "skipped": {}}
    for case in cases or list(CASES):
        if case not in CASES:
            raise ValueError("unknown case %s" % case)
        tmp = os.path.join(work, "build")
        src = os.path.join(tmp, "src")
        os.makedirs(src)
        marker = os.path.join(markers, case)
        try:
            app = make_app(src, case, marker, plist=case != "zip-no-plist")
            m["cases"][case] = {"file": _pack(case, src, app, corpus, tmp), "marker": marker, "what": CASES[case]}
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            m["skipped"][case] = str(exc)
        finally:
            _remove(tmp)
    with open(os.path.join(folder, MANIFEST), "w") as fh:
        json.dump(m, fh, indent=2)
    return m


def load(folder: str) -> Dict[str, Any]:
    path = os.path.join(os.path.abspath(os.path.expanduser(folder)), MANIFEST)
    if not os.path.isfile(path):
        raise ValueError("no test files in %s: run `machawkeye gkbench build` first" % folder)
    with open(path) as fh:
        return json.load(fh)


def _remove(path: str) -> None:
    if system.IS_MACOS and os.path.isdir(path):
        subprocess.run(["chmod", "-RN", path], capture_output=True)
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path, ignore_errors=True)
    elif os.path.lexists(path):
        os.unlink(path)


# --------------------------------------------------------------------------
# Marks
# --------------------------------------------------------------------------
def quarantine_value() -> str:
    """The mark Safari writes: flags, time, program, id."""
    return "0083;%x;Safari;%s" % (int(time.time()), str(uuid.uuid4()).upper())


def mark(path: str) -> None:
    _tool(["xattr", "-w", QUARANTINE, quarantine_value(), path])


def quarantined_mount(path: str) -> bool:
    """A volume mounted from a marked image carries the mark as a mount option, not on each file."""
    for line in system.run(["mount"]).splitlines():
        m = re.search(r" on (.+) \(([^)]*)\)$", line)
        if m and (path == m.group(1) or path.startswith(m.group(1) + "/")) and m.group(1) != "/":
            return "quarantine" in m.group(2)
    return False


def read_marks(app: str, marks: Marks = system.list_xattrs) -> Dict[str, Any]:
    """Which parts of an app carry the mark. Links are skipped: Gatekeeper follows them."""
    parts = [(app, ".")] + [(p, rel) for p, rel in _files(app) if not os.path.islink(p)]
    missing = [rel for p, rel in parts if QUARANTINE not in marks(p)]
    if len(missing) == len(parts) and quarantined_mount(app):
        return {"state": "kept", "missing": [], "mount": True}
    state = "kept" if not missing else "lost" if len(missing) == len(parts) else "partial"
    return {"state": state, "missing": missing[:20], "mount": False}


def find_apps(folder: str) -> List[str]:
    """Test apps below ``folder``: by name, because one case has no Info.plist."""
    out = []
    for d, dirs, names in os.walk(folder):
        for n in list(dirs):
            if n.startswith("MHE-") and n.endswith(".app"):
                out.append(os.path.join(d, n))
                dirs.remove(n)
    return sorted(out)


def case_of(app: str) -> str:
    return os.path.basename(app)[4:-4]


# --------------------------------------------------------------------------
# Opening
# --------------------------------------------------------------------------
def _tree(folder: str) -> Dict[str, int]:
    out = {}
    for p, rel in _files(folder):
        try:
            out[rel] = os.lstat(p).st_size
        except OSError:
            pass
    return out


def wait_new(folder: str, before: Dict[str, int], timeout: float, quiet: float = 1.5) -> bool:
    """Wait until something new is in ``folder`` and it stops changing."""
    end, last, since = time.time() + timeout, before, time.time()
    while time.time() < end:
        now = _tree(folder)
        if now != last:
            last, since = now, time.time()
        elif now != before and time.time() - since >= quiet:
            return True
        time.sleep(0.25)
    return last != before


def _volumes() -> set:
    return set(os.listdir("/Volumes")) if os.path.isdir("/Volumes") else set()


def _open(args: List[str]) -> "subprocess.Popen[bytes]":
    """`open` waits while a Gatekeeper dialog is on screen, so never wait for it."""
    return subprocess.Popen(["open"] + args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _end(p: "subprocess.Popen[bytes]") -> bool:
    """End an `open` that is still waiting. True when it was."""
    waiting = p.poll() is None
    if waiting:
        p.kill()
    p.wait()
    return waiting


def open_like_user(path: str, timeout: float = 30) -> Dict[str, Any]:
    """Open an archive or disk image with the program macOS uses. Returns where the content is."""
    folder = os.path.dirname(path)
    if path.endswith(".dmg"):
        before = _volumes()
        p = _open(["-g", path])
        end, new = time.time() + timeout, []
        while time.time() < end and not new:
            time.sleep(0.25)
            new = [v for v in _volumes() - before if v.startswith("mhe-")]
        time.sleep(1)
        _end(p)
        return {"folder": os.path.join("/Volumes", new[0]) if new else "", "volume": True}
    before_tree = _tree(folder)
    p = _open(["-g", "-a", "Archive Utility", path])
    done = wait_new(folder, before_tree, timeout)
    _end(p)
    return {"folder": folder if done else "", "volume": False}


def open_with(cmd: str) -> Callable[..., Dict[str, Any]]:
    """Open archives with a command of the user, such as a client of the service under test."""
    def opener(path: str, timeout: float = 30) -> Dict[str, Any]:
        folder = os.path.dirname(path)
        before = _tree(folder)
        subprocess.run(cmd.replace("{in}", shlex.quote(path)).replace("{out}", shlex.quote(folder)), shell=True,
                       capture_output=True, timeout=max(timeout, 1))
        return {"folder": folder if _tree(folder) != before else "", "volume": False}
    return opener


def unpack(path: str, opener: Callable[..., Dict[str, Any]], timeout: float,
           marks: Marks = system.list_xattrs) -> Dict[str, Any]:
    """Open ``path`` and any archive that comes out of it, until there is an app."""
    steps, volumes = [], []
    seen = {path}
    for _ in range(4):
        got = opener(path, timeout)
        if not got["folder"]:
            return {"apps": [], "steps": steps, "volumes": volumes}
        if got["volume"]:
            volumes.append(got["folder"])
        apps = find_apps(got["folder"])
        if apps:
            return {"apps": apps, "steps": steps, "volumes": volumes}
        inner = [p for p, _ in _files(got["folder"]) if p.endswith(ARCHIVES) and p not in seen and os.path.isfile(p)]
        if not inner:
            break
        path = inner[0]
        seen.add(path)
        steps.append({"file": os.path.basename(path), "marked": QUARANTINE in marks(path)})
    return {"apps": [], "steps": steps, "volumes": volumes}


def launch(app: str, marker: str, timeout: float = 10) -> bool:
    """Open an app as a double click does. True when it ran."""
    if os.path.exists(marker):
        os.unlink(marker)
    p = _open([app])
    end = time.time() + timeout
    while time.time() < end and not os.path.exists(marker):
        time.sleep(0.25)
    ran = os.path.exists(marker)
    _end(p)
    if not ran:
        # close the dialog by ending the agent that shows it (macOS starts it again): left open, it could hold back
        # the check of the next app, and a bypass would look like a blocked one
        subprocess.run(["killall", "CoreServicesUIAgent"], capture_output=True, timeout=30)
        time.sleep(1)
    return ran


# --------------------------------------------------------------------------
# Verdicts
# --------------------------------------------------------------------------
def verdict(state: str, ran: Optional[bool], controls_ok: Optional[bool]) -> str:
    """bypass: it ran unapproved. lead: a mark is missing. ok: nothing to look at. invalid: a control failed."""
    if ran is not None and not controls_ok:
        return "invalid"
    if ran:
        return "bypass"
    if state in ("lost", "partial"):
        return "lead"
    return "ok"


def controls(folder: str, do_launch: bool, marker_fn: Callable[[str], None] = mark, marks: Marks = system.list_xattrs,
             launcher: Callable[..., bool] = launch) -> Dict[str, Any]:
    """An unmarked and a marked copy of the same app, to know whether this Mac gives usable answers."""
    out: Dict[str, Any] = {}
    base = os.path.join(folder, "work", "controls")
    _remove(base)
    for name in ("unmarked", "marked"):
        d = os.path.join(base, name)
        os.makedirs(d)
        marker = os.path.join(folder, "markers", "control-" + name)
        app = make_app(d, "control-" + name, marker)
        if name == "marked":
            for p, _ in [(app, "")] + list(_files(app)):
                marker_fn(p)
        out[name] = {"state": read_marks(app, marks)["state"], "ran": launcher(app, marker) if do_launch else None}
    out["marks_ok"] = out["unmarked"]["state"] == "lost" and out["marked"]["state"] == "kept"
    out["launch_ok"] = (out["unmarked"]["ran"] and not out["marked"]["ran"]) if do_launch else None
    return out


def assess(apps: List[str], manifest: Dict[str, Any], do_launch: bool, ctl: Dict[str, Any],
           marks: Marks = system.list_xattrs, launcher: Callable[..., bool] = launch) -> List[Dict[str, Any]]:
    out = []
    for app in apps:
        case = case_of(app)
        c = manifest["cases"].get(case)
        if not c:
            continue
        got = read_marks(app, marks)
        ran = launcher(app, c["marker"]) if do_launch else None
        out.append({"case": case, "what": c["what"], "app": app, "marks": got["state"], "missing": got["missing"],
                    "mount": got["mount"], "ran": ran, "verdict": verdict(got["state"], ran, ctl["launch_ok"])
                    if ctl["marks_ok"] else "invalid"})
    return out


def run(folder: str, do_launch: bool = False, handler: str = "", timeout: float = 30,
        cases: Optional[List[str]] = None, log: Callable[[str], None] = lambda s: None,
        marker_fn: Callable[[str], None] = mark, marks: Marks = system.list_xattrs,
        launcher: Callable[..., bool] = launch) -> Dict[str, Any]:
    m = load(folder)
    folder = m["folder"]
    unknown = [c for c in cases or [] if c not in CASES]
    if unknown:
        raise ValueError("unknown case %s" % ", ".join(unknown))
    opener = open_with(handler) if handler else open_like_user
    ctl = controls(folder, do_launch, marker_fn, marks, launcher)
    results: List[Dict[str, Any]] = []
    for case, c in m["cases"].items():
        if case == "pkg" or (cases and case not in cases):
            continue
        log("%s: %s" % (case, c["what"]))
        work = os.path.join(folder, "work", case)
        _remove(work)
        os.makedirs(work)
        copy = shutil.copyfile(c["file"], os.path.join(work, os.path.basename(c["file"])))
        marker_fn(copy)
        got = unpack(copy, opener, timeout, marks)
        rows = assess(got["apps"], m, do_launch, ctl, marks, launcher)
        for r in rows:
            r["steps"] = got["steps"]
            if r["verdict"] == "ok" and not all(s["marked"] for s in got["steps"]):
                r["verdict"] = "lead"  # the inner archive came out unmarked
        results += rows or [{"case": case, "what": c["what"], "verdict": "not opened", "steps": got["steps"]}]
        for v in got["volumes"]:
            subprocess.run(["hdiutil", "detach", "-quiet", "-force", v], capture_output=True, timeout=60)
    if do_launch and ctl["launch_ok"]:
        # the blocked apps must not have left this Mac unable to open anything
        ctl["end_ran"] = launcher(os.path.join(folder, "work", "controls", "unmarked", app_name("control-unmarked")),
                                  os.path.join(folder, "markers", "control-unmarked"))
        if not ctl["end_ran"]:
            ctl["launch_ok"] = False
            for r in results:
                if r.get("ran") is False:
                    r["verdict"] = "invalid"
    return {"os": system.os_info(), "handler": handler or "Archive Utility / disk image mounter", "controls": ctl,
            "results": results, "skipped": m["skipped"]}


def check(where: str, folder: str, do_launch: bool = False, marks: Marks = system.list_xattrs,
          launcher: Callable[..., bool] = launch, marker_fn: Callable[[str], None] = mark) -> Dict[str, Any]:
    """Marks of the test apps found in a folder, such as ~/Downloads after a Safari download."""
    m = load(folder)
    ctl = controls(m["folder"], do_launch, marker_fn, marks, launcher)
    where = os.path.abspath(os.path.expanduser(where))
    return {"os": system.os_info(), "handler": "found in " + where, "controls": ctl, "skipped": {},
            "results": assess(find_apps(where), m, do_launch, ctl, marks, launcher)}


def compare(old: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    """Cases whose answer differs between two runs, for example before and after an update."""
    def key(r):
        return (r.get("marks"), tuple(r.get("missing") or []), r.get("ran"), r["verdict"])
    a, b = ({r["case"]: r for r in d["results"]} for d in (old, new))
    return ["%s: %s -> %s" % (c, "/".join(str(x) for x in (a[c].get("marks"), a[c]["verdict"])),
                              "/".join(str(x) for x in (b[c].get("marks"), b[c]["verdict"])))
            for c in sorted(set(a) & set(b)) if key(a[c]) != key(b[c])]


# --------------------------------------------------------------------------
# Safari downloads
# --------------------------------------------------------------------------
class _Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass


def server(folder: str, port: int = 0) -> http.server.ThreadingHTTPServer:
    """The corpus on this Mac only, so that Safari itself downloads and marks it."""
    corpus = os.path.join(load(folder)["folder"], "corpus")
    return http.server.ThreadingHTTPServer(("127.0.0.1", port), partial(_Handler, directory=corpus))
