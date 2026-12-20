"""Scan orchestration: discovery -> parallel static analysis -> system context
join -> rules -> SQLite."""
from __future__ import annotations

import os
import stat
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from . import __version__, db, macho, rules, system
from .analyzer import analyze_file
from .bundles import bundle_info, enclosing_bundle

DEFAULT_EXCLUDES = [
    "/System/Volumes", "/dev", "/proc", "/sys", "/Volumes", "/private/var/vm", "/private/var/folders",
    "/.Spotlight-V100", "/.fseventsd", "/cores", "/private/var/db/uuidtext", "/private/var/db/diagnostics",
    "/Library/Developer/CoreSimulator", "/System/Library/Caches", "/Library/Caches", "/private/var/db/dyld",
    "/System/Library/AssetsV2", "/private/var/MobileSoftwareUpdate",
]
HELPER_DIR = "/Library/PrivilegedHelperTools"
INTERESTING_TYPES_DEFAULT = {macho.MH_EXECUTE}
INTERESTING_TYPES_ALL = {macho.MH_EXECUTE, macho.MH_DYLIB, macho.MH_BUNDLE, macho.MH_KEXT_BUNDLE}


@dataclass
class ScanOptions:
    roots: List[str] = field(default_factory=lambda: ["/"])
    as_uid: Optional[int] = None  # model this uid as the attacker (default: invoking user)
    sysroot: str = "/"   # analyse a mounted / copied macOS filesystem instead of the live system
    output: str = "machawkeye.db"
    excludes: List[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    include_libraries: bool = False
    jobs: int = max(1, (os.cpu_count() or 2) - 1)
    tcc_dbs: List[str] = field(default_factory=list)
    auth_db: Optional[str] = None
    trust_cache: bool = False
    processes: bool = True
    launchd: bool = True
    quiet: bool = False
    limit: Optional[int] = None
    disabled_rules: List[str] = field(default_factory=list)


class Progress:
    def __init__(self, quiet: bool):
        self.quiet = quiet
        self.last = 0.0

    def log(self, msg: str) -> None:
        if not self.quiet:
            sys.stderr.write("\r\033[K[machawkeye] %s\n" % msg)
            sys.stderr.flush()

    def tick(self, msg: str, force: bool = False) -> None:
        if self.quiet:
            return
        now = time.time()
        if force or now - self.last > 0.2:
            self.last = now
            sys.stderr.write("\r\033[K[machawkeye] %s" % msg[:150])
            sys.stderr.flush()


def discover(roots: Iterable[str], excludes: Iterable[str], types: Set[int],
             progress: Optional[Progress] = None, limit: Optional[int] = None):
    """Yield ("macho", path, filetype) and ("script", path, interpreter)."""
    excl = {os.path.normpath(e) for e in excludes}
    seen = 0
    found = 0
    for root in roots:
        root = os.path.abspath(root)
        if os.path.isfile(root):
            ft = macho.sniff(root)
            if ft is not None:
                yield ("macho", root, ft)
            continue
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            dirnames[:] = [d for d in dirnames if os.path.join(dirpath, d) not in excl]
            in_macos_dir = dirpath.endswith("/Contents/MacOS")
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                seen += 1
                if progress and seen % 2000 == 0:
                    progress.tick("discovering: %d files seen, %d candidates (%s)" % (seen, found, dirpath))
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_size < 64:
                    continue
                executable = bool(st.st_mode & 0o111)
                want_libs = types is INTERESTING_TYPES_ALL and fn.endswith((".dylib", ".so", ".bundle"))
                if not (executable or in_macos_dir or want_libs):
                    continue
                ft = macho.sniff(p)
                if ft is not None:
                    if ft in types:
                        found += 1
                        yield ("macho", p, ft)
                        if limit and found >= limit:
                            return
                elif executable:
                    try:
                        with open(p, "rb") as fh:
                            head = fh.read(128)
                    except OSError:
                        continue
                    if head.startswith(b"#!"):
                        yield ("script", p, head[2:].split(b"\n")[0].strip().decode("utf-8", "replace"))


def _worker(args):
    path, principal, sysroot = args
    try:
        return analyze_file(path, principal, sysroot)
    except Exception as exc:  # never kill the pool
        return {"path": path, "errors": ["analyze: %r" % exc]}


def collect_context(opts: ScanOptions, progress: Progress) -> system.SystemContext:
    who = system.Principal.for_uid(opts.as_uid) if opts.as_uid is not None else system.Principal.current()
    ctx = system.SystemContext(principal=who)
    progress.log("modelling attacker as user '%s' (uid %d)" % (ctx.principal.name, ctx.principal.uid))
    live = opts.sysroot in ("", "/")
    ctx.os = system.os_info() if live else _offline_os(opts.sysroot)
    if opts.processes and live:
        ctx.processes = system.running_processes()
        progress.log("running processes: %d unique executables" % len(ctx.processes))
    dbs = [(p, "custom") for p in opts.tcc_dbs] or system.default_tcc_dbs(opts.sysroot)
    ctx.tcc_rows = system.read_tcc(dbs, ctx.warnings)
    ctx.tcc = system.tcc_granted(ctx.tcc_rows)
    progress.log("TCC: %d rows, %d clients with grants" % (len(ctx.tcc_rows), len(ctx.tcc)))
    ctx.auth_rules = system.read_auth_db(opts.auth_db or system.rooted(opts.sysroot, "/var/db/auth.db"),
                                         ctx.warnings)
    if opts.launchd:
        ctx.launchd = system.discover_launchd(ctx.principal, (), opts.sysroot)
        progress.log("launchd jobs: %d" % len(ctx.launchd))
    if opts.trust_cache and live:
        ctx.trust_cache = system.read_trust_caches(ctx.warnings)
        progress.log("trust cache entries: %d" % len(ctx.trust_cache))
    return ctx


def _offline_os(sysroot: str) -> Dict[str, str]:
    import plistlib
    info = {"platform": "darwin (offline: %s)" % sysroot}
    p = system.rooted(sysroot, "/System/Library/CoreServices/SystemVersion.plist")
    try:
        with open(p, "rb") as fh:
            sv = plistlib.load(fh)
        info.update(product=sv.get("ProductName", ""), version=sv.get("ProductVersion", ""),
                    build=sv.get("ProductBuildVersion", ""))
    except Exception:
        pass
    return info


def enrich(f: Dict[str, Any], ctx: system.SystemContext, jobs_by_prog: Dict[str, List[Dict[str, Any]]],
           helper_dir: str = HELPER_DIR) -> None:
    path, real = f["path"], f.get("realpath") or f["path"]
    jobs = jobs_by_prog.get(real, []) + [j for j in jobs_by_prog.get(path, []) if path != real]
    f["launchd_jobs"] = jobs
    f["is_daemon"] = any("daemon" in j["domain"] for j in jobs)
    mach = []
    for j in jobs:
        mach.extend(j["mach_services"])
    procs = ctx.processes.get(real, []) or ctx.processes.get(path, [])
    f["running"] = procs
    f["is_helper_tool"] = path.startswith(helper_dir + "/") or "/Contents/Library/LaunchServices/" in path
    root_reason = ""
    if any(j["user"] == "root" for j in jobs):
        root_reason = "launchd job runs as root"
    elif any(p["user"] == "root" for p in procs):
        root_reason = "running as root"
    elif path.startswith(helper_dir + "/"):
        root_reason = "privileged helper tool"
    f["run_as_root"] = bool(root_reason)
    f["root_reason"] = root_reason
    b = f.get("bundle") or ""
    binfo = bundle_info(b) if b else {}
    f["bundle_info"] = binfo
    f["is_bundle_main"] = bool(binfo and binfo.get("executable")
                               and os.path.basename(path) == binfo["executable"]
                               and os.path.dirname(path) in (os.path.join(b, "Contents", "MacOS"), b))
    if b.endswith(".xpc") and f["is_bundle_main"] and binfo.get("bundle_id"):
        mach.append(binfo["bundle_id"] + " (app-scoped XPC service)")
    f["mach_services"] = sorted(set(mach))
    ids = {x for x in (f.get("identifier"), binfo.get("bundle_id") if f["is_bundle_main"] else None) if x}
    grants = []
    for cid in ids:
        grants.extend(ctx.tcc.get(cid, []))
    grants.extend(g for g in ctx.tcc.get(path, []) + ctx.tcc.get(real, []) if g.get("client_type") == 1)
    f["tcc_grants"] = grants
    tc = [ctx.trust_cache[h] for h in f.get("cdhashes") or [] if h in ctx.trust_cache]
    f["in_trust_cache"] = bool(tc)
    f["trust_cache_category"] = tc[0] if tc else None
    f["auth_rules"] = [r for r in ctx.auth_rules if any(r["name"].startswith(i + ".") for i in ids)]


def scan(opts: ScanOptions, on_progress: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
    progress = Progress(opts.quiet)
    t0 = time.time()
    ctx = collect_context(opts, progress)
    for w in ctx.warnings:
        progress.log("WARNING: " + w)

    types = INTERESTING_TYPES_ALL if opts.include_libraries else INTERESTING_TYPES_DEFAULT
    if opts.sysroot not in ("", "/"):
        opts.excludes = [system.rooted(opts.sysroot, e) for e in opts.excludes]
        if opts.roots == ["/"]:
            opts.roots = [opts.sysroot]
    targets: Dict[str, int] = {}
    scripts: Dict[str, str] = {}
    for kind, p, extra in discover(opts.roots, opts.excludes, types, progress, opts.limit):
        if kind == "macho":
            targets[p] = extra
        else:
            scripts[p] = extra
    # always include privileged entry points, even outside the requested roots
    extra_paths = [j["program"] for j in ctx.launchd if j.get("program", "").startswith("/")]
    extra_paths += list(ctx.processes.keys())
    helper_dir = system.rooted(opts.sysroot, HELPER_DIR)
    full = opts.roots == ["/"] or [os.path.abspath(r) for r in opts.roots] == [os.path.abspath(opts.sysroot)]
    if os.path.isdir(helper_dir):
        extra_paths += [os.path.join(helper_dir, x) for x in os.listdir(helper_dir)]
    if full:
        for p in extra_paths:
            if p not in targets and os.path.isfile(p):
                ft = macho.sniff(p)
                if ft is not None:
                    targets[p] = ft
    progress.tick("discovery done: %d Mach-O targets, %d scripts" % (len(targets), len(scripts)), True)
    progress.log("")

    results: List[Dict[str, Any]] = _analyze_all(list(targets), ctx.principal, opts, progress)

    # bundles + embedded launchd jobs (SMAppService / SMJobBless)
    bundles: Dict[str, Dict[str, Any]] = {}
    for f in results:
        if f.get("bundle"):
            bundles.setdefault(f["bundle"], bundle_info(f["bundle"]))
    extra_jobs = []
    for b, info in list(bundles.items()):
        for plist, domain in info.get("embedded_launchd") or []:
            extra_jobs.append((plist, domain, b))
    if extra_jobs:
        for plist, domain, b in extra_jobs:
            j = system.parse_launchd_plist(plist, domain, ctx.principal, b, opts.sysroot)
            if j:
                ctx.launchd.append(j)
        missing = [j["program"] for j in ctx.launchd if j["program"].startswith("/")
                   and j["program"] not in targets and os.path.isfile(j["program"])
                   and macho.sniff(j["program"]) is not None]
        if missing:
            results += _analyze_all(missing, ctx.principal, opts, progress)

    jobs_by_prog: Dict[str, List[Dict[str, Any]]] = {}
    for j in ctx.launchd:
        if j["program"]:
            jobs_by_prog.setdefault(os.path.realpath(j["program"]), []).append(j)
            jobs_by_prog.setdefault(j["program"], []).append(j)
    for k in list(jobs_by_prog):  # de-dup lists that got the same job twice
        seen, uniq = set(), []
        for j in jobs_by_prog[k]:
            if id(j) not in seen:
                seen.add(id(j))
                uniq.append(j)
        jobs_by_prog[k] = uniq

    con = db.init(opts.output)
    counts = {s: 0 for s in rules.SEVERITY_ORDER}
    id_by_real: Dict[str, int] = {}
    for i, f in enumerate(results):
        if "filetype" not in f:
            continue
        enrich(f, ctx, jobs_by_prog, helper_dir)
        findings = rules.evaluate(f, opts.disabled_rules)
        rules.summarize(f, findings)
        for x in findings:
            counts[x.severity] += 1
        bid = db.insert_binary(con, f, [x.to_dict() for x in findings])
        id_by_real[f.get("realpath") or f["path"]] = bid
        id_by_real.setdefault(f["path"], bid)
        if i % 200 == 0:
            progress.tick("rules + storage: %d/%d" % (i, len(results)))
    for b in bundles.values():
        db.insert_bundle(con, b)
    for j in ctx.launchd:
        bid = id_by_real.get(os.path.realpath(j["program"])) if j["program"] else None
        db.insert_job(con, j, bid)
        if bid is None and "FS-LAUNCHD-WRITABLE" not in opts.disabled_rules:
            jf = rules.evaluate_job(j)
            for x in jf:
                counts[x.severity] += 1
            db.insert_findings(con, None, j["plist_path"], [x.to_dict() for x in jf])
    for r in ctx.tcc_rows:
        bid = id_by_real.get(r["client"]) if r["client_type"] == 1 else None
        con.execute("INSERT INTO tcc VALUES (?,?,?,?,?,?,?)",
                    (r["client"], r["client_type"], r["service"], r["auth_value"], r["indirect"], r["db"], bid))
    for p, procs in ctx.processes.items():
        for pr in procs:
            con.execute("INSERT INTO processes VALUES (?,?,?,?)", (pr["pid"], pr["user"], p, id_by_real.get(p)))
    con.executemany("INSERT INTO auth_rules VALUES (?,?,?,?)",
                    [(r["name"], r["class"], r["group"], r["comment"]) for r in ctx.auth_rules])
    referenced = {a for j in ctx.launchd for a in j["program_args"] if a.startswith("/")}
    for p in set(scripts) | {r for r in referenced if r in scripts or r.endswith((".sh", ".py", ".pl", ".rb"))}:
        if not os.path.isfile(p):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        w, why = system.can_write_file(p, ctx.principal)
        con.execute("INSERT OR REPLACE INTO scripts VALUES (?,?,?,?,?,?)",
                    (p, scripts.get(p, ""), system.owner_name(st.st_uid), oct(stat.S_IMODE(st.st_mode)), int(w), why))
    elapsed = time.time() - t0
    meta = {"tool_version": __version__, "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)),
            "elapsed_seconds": round(elapsed, 1), "roots": opts.roots, "principal": ctx.principal.name,
            "principal_uid": ctx.principal.uid, "ran_as_uid": os.getuid(), "os": ctx.os,
            "warnings": ctx.warnings, "binaries": len([r for r in results if "filetype" in r]),
            "findings": counts, "launchd_jobs": len(ctx.launchd), "tcc_rows": len(ctx.tcc_rows),
            "include_libraries": opts.include_libraries, "sysroot": opts.sysroot}
    for k, v in meta.items():
        db.set_meta(con, k, v)
    con.commit()
    con.close()
    progress.tick("done", True)
    progress.log("")
    progress.log("scan finished in %.1fs: %d binaries, findings %s -> %s"
                 % (elapsed, meta["binaries"], counts, opts.output))
    return meta


def _analyze_all(paths: List[str], principal, opts: ScanOptions, progress: Progress) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    total = len(paths)
    if opts.jobs <= 1 or total < 50:
        for i, p in enumerate(paths):
            results.append(_worker((p, principal, opts.sysroot)))
            progress.tick("analyzing %d/%d %s" % (i + 1, total, p))
        return results
    with ProcessPoolExecutor(max_workers=opts.jobs) as ex:
        futs = [ex.submit(_worker, (p, principal, opts.sysroot)) for p in paths]
        for i, fut in enumerate(as_completed(futs)):
            try:
                r = fut.result()
            except Exception:
                continue
            results.append(r)
            progress.tick("analyzing %d/%d %s" % (i + 1, total, r.get("path", "")))
    return results
