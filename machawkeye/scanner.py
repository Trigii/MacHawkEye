"""Scan orchestration: discovery -> parallel static analysis -> system context
join -> rules -> SQLite."""
from __future__ import annotations

import os
import re
import stat
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from . import __version__, db, macho, patterns, pkgscan, rules, surface, system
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
    system_only: bool = False      # only OS / apps / daemons locations, skip user homes
    include_home_noise: bool = False  # do not prune CloudStorage, caches, containers... in homes
    disabled_rules: List[str] = field(default_factory=list)


# Directory *names* pruned anywhere (huge, never hold system attack surface)
DEFAULT_EXCLUDE_NAMES = {"node_modules", ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", ".tox", ".Trash",
                         ".cache", ".npm", ".gradle", ".cargo", ".rustup", ".pyenv", ".nvm", "DerivedData",
                         ".DocumentRevisions-V100", ".MobileBackups", "Backups.backupdb"}
# Paths relative to every home directory that are pruned
HOME_EXCLUDES = ["Library/CloudStorage", "Library/Mobile Documents", "Library/Caches", "Library/Group Containers",
                 "Library/Containers", "Library/Developer", "Library/Logs", "Library/Metadata", "Library/Mail",
                 "Library/Messages", "Library/Photos", "Pictures", "Music", "Movies", "Library/Application Support/MobileSync"]
# --system-only roots: where the OS, apps, daemons and helpers live
SYSTEM_ROOTS = ["/Applications", "/System/Applications", "/System/Library", "/System/Cryptexes", "/Library", "/usr",
                "/bin", "/sbin", "/opt", "/private/etc", "/private/var/db/com.apple.xpc.roleaccountd.staging"]
CRYPTEXES = ("/System/Cryptexes/App", "/System/Cryptexes/OS")
DRIVER_DIR_RE = re.compile(r"\.(kext|dext)(/Contents)?$")
SF_DATALESS = 0x40000000   # macOS: file content lives in the cloud (reading it triggers a download)


def home_excludes(sysroot: str = "/") -> List[str]:
    users = system.rooted(sysroot, "/Users")
    homes = []
    if os.path.isdir(users):
        homes = [os.path.join(users, u) for u in os.listdir(users)]
    homes.append(os.path.expanduser("~"))
    return [os.path.join(h, rel) for h in set(homes) for rel in HOME_EXCLUDES]


def _fmt_dur(sec: float) -> str:
    sec = int(sec)
    return "%dm%02ds" % (sec // 60, sec % 60) if sec >= 60 else "%ds" % sec


class Progress:
    def __init__(self, quiet: bool):
        self.quiet = quiet
        self.last = 0.0
        self.tty = sys.stderr.isatty()
        self.phase = ""
        self.phase_start = time.time()
        self.t0 = time.time()

    def start(self, phase: str, msg: str = "") -> None:
        self.phase, self.phase_start = phase, time.time()
        self.log("[%s] %s" % (phase, msg) if msg else "[%s]" % phase)

    def log(self, msg: str) -> None:
        if not self.quiet:
            sys.stderr.write(("\r\033[K" if self.tty else "") + "[machawkeye] %s\n" % msg)
            sys.stderr.flush()

    def tick(self, msg: str, force: bool = False, done: int = 0, total: int = 0) -> None:
        if self.quiet:
            return
        now = time.time()
        interval = 0.25 if self.tty else 10.0
        if not (force or now - self.last > interval):
            return
        self.last = now
        el = now - self.phase_start
        extra = "elapsed %s" % _fmt_dur(el)
        if total and done:
            rate = done / max(el, 1e-6)
            extra += ", %d/%d (%d%%), %.0f/s, ETA %s" % (done, total, 100 * done // total, rate,
                                                         _fmt_dur((total - done) / max(rate, 1e-6)))
        line = "[%s] %s | %s" % (self.phase, msg, extra)
        width = 200
        try:
            width = os.get_terminal_size(2).columns - 2
        except OSError:
            pass
        if self.tty:
            sys.stderr.write("\r\033[K[machawkeye] " + line[: max(40, width - 14)])
        else:
            sys.stderr.write("[machawkeye] " + line + "\n")
        sys.stderr.flush()


def discover(roots: Iterable[str], excludes: Iterable[str], types: Set[int],
             progress: Optional[Progress] = None, limit: Optional[int] = None,
             exclude_names: Iterable[str] = DEFAULT_EXCLUDE_NAMES, stats: Optional[Dict[str, int]] = None):
    """Yield ("macho", path, filetype), ("script", path, interpreter), ("profile", path, "") for sandbox profiles
    and ("driver", path, "") for the Info.plist of kernel extensions and drivers.

    Iterative os.scandir walk (one stat per entry), no symlink following, prunes
    excluded paths/names and never opens cloud-only (dataless) files.
    """
    excl = {os.path.normpath(e) for e in excludes}
    names = set(exclude_names)
    st_ = stats if stats is not None else {}
    st_.update(files=0, dirs=0, candidates=0, skipped_cloud=0, pruned=0)
    want_libs_all = types is INTERESTING_TYPES_ALL
    for root in roots:
        root = os.path.abspath(root)
        if os.path.isfile(root):
            ft = macho.sniff(root)
            if ft is not None:
                yield ("macho", root, ft)
            continue
        stack = [root]
        while stack:
            d = stack.pop()
            st_["dirs"] += 1
            in_macos_dir = d.endswith("/Contents/MacOS")
            try:
                it = os.scandir(d)
            except OSError:
                continue
            with it:
                subdirs = []
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            if e.name in names or e.path in excl:
                                st_["pruned"] += 1
                                continue
                            subdirs.append(e.path)
                            continue
                        if not e.is_file(follow_symlinks=False):
                            continue
                        st_["files"] += 1
                        if progress and st_["files"] % 5000 == 0:
                            progress.tick("%d files, %d dirs, %d Mach-O candidates, in %s"
                                          % (st_["files"], st_["dirs"], st_["candidates"], d))
                        fst = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if e.name.endswith(".sb") or (e.name == "Info.plist" and DRIVER_DIR_RE.search(d)):
                        if not getattr(fst, "st_flags", 0) & SF_DATALESS:
                            yield ("profile" if e.name.endswith(".sb") else "driver", e.path, "")
                        continue
                    if fst.st_size < 64:
                        continue
                    executable = bool(fst.st_mode & 0o111)
                    want_libs = want_libs_all and e.name.endswith((".dylib", ".so", ".bundle"))
                    if not (executable or in_macos_dir or want_libs):
                        continue
                    if getattr(fst, "st_flags", 0) & SF_DATALESS:
                        st_["skipped_cloud"] += 1
                        continue
                    ft = macho.sniff(e.path)
                    if ft is not None:
                        if ft in types:
                            st_["candidates"] += 1
                            yield ("macho", e.path, ft)
                            if limit and st_["candidates"] >= limit:
                                return
                    elif executable:
                        try:
                            with open(e.path, "rb") as fh:
                                head = fh.read(128)
                        except OSError:
                            continue
                        if head.startswith(b"#!"):
                            yield ("script", e.path, head[2:].split(b"\n")[0].strip().decode("utf-8", "replace"))
                stack.extend(reversed(sorted(subdirs)))


def _worker(args):
    path, principal, sysroot = args
    try:
        return analyze_file(path, principal, sysroot)
    except Exception as exc:  # never kill the pool
        return {"path": path, "errors": ["analyze: %r" % exc]}


def collect_context(opts: ScanOptions, progress: Progress) -> system.SystemContext:
    who = system.Principal.for_uid(opts.as_uid) if opts.as_uid is not None else system.Principal.current()
    who.base = opts.sysroot or "/"
    ctx = system.SystemContext(principal=who)
    progress.start("1/4 context", "processes, TCC, auth.db, launchd")
    progress.log("modelling attacker as user '%s' (uid %d)" % (ctx.principal.name, ctx.principal.uid))
    live = opts.sysroot in ("", "/")
    ctx.os = system.os_info() if live else _offline_os(opts.sysroot)
    if opts.processes and live:
        ctx.processes = system.running_processes()
        progress.log("running processes: %d unique executables" % len(ctx.processes))
        by_pid = {p["pid"]: path for path, ps in ctx.processes.items() for p in ps}
        ctx.listeners = surface.parse_netstat(system.run(["netstat", "-anv"]), by_pid) if system.IS_MACOS else set()
    dbs = [(p, "custom") for p in opts.tcc_dbs] or system.default_tcc_dbs(opts.sysroot)
    ctx.tcc_rows = system.read_tcc(dbs, ctx.warnings, ctx.tcc_unread)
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
    f["tcc_unread"] = list(ctx.tcc_unread)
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
    offline = opts.sysroot not in ("", "/")
    full = opts.roots == ["/"] or opts.system_only
    if offline:
        opts.excludes = [system.rooted(opts.sysroot, e) for e in opts.excludes]
    if opts.system_only and opts.roots == ["/"]:
        roots = [system.rooted(opts.sysroot, r) for r in SYSTEM_ROOTS]
        users = system.rooted(opts.sysroot, "/Users")
        if os.path.isdir(users):
            roots += [os.path.join(users, u, "Applications") for u in os.listdir(users)]
        opts.roots = [r for r in roots if os.path.isdir(r)]
    elif offline and opts.roots == ["/"]:
        opts.roots = [opts.sysroot]
    if full:  # Safari and WebKit live behind symlinks that the walk does not follow
        cryptexes = [system.rooted(opts.sysroot, c) for c in CRYPTEXES]
        opts.roots = list(opts.roots) + [c for c in cryptexes if os.path.isdir(c) and c not in opts.roots]
    excludes = list(opts.excludes)
    if not opts.include_home_noise:
        excludes += home_excludes(opts.sysroot)
    targets: Dict[str, int] = {}
    scripts: Dict[str, str] = {}
    surface_files: Dict[str, List[str]] = {"profile": [], "driver": []}
    dstats: Dict[str, int] = {}
    progress.start("2/4 discovery", "walking %s (skipping caches, cloud storage, venvs, node_modules...)"
                   % ", ".join(opts.roots[:6]) + (" +%d more" % (len(opts.roots) - 6) if len(opts.roots) > 6 else ""))
    for kind, p, extra in discover(opts.roots, excludes, types, progress, opts.limit, stats=dstats):
        if kind == "macho":
            targets[p] = extra
        elif kind == "script":
            scripts[p] = extra
        else:
            surface_files[kind].append(p)
    # always include privileged entry points, even outside the requested roots
    extra_paths = [j["program"] for j in ctx.launchd if j.get("program", "").startswith("/")]
    extra_paths += list(ctx.processes.keys())
    helper_dir = system.rooted(opts.sysroot, HELPER_DIR)
    full = full or [os.path.abspath(r) for r in opts.roots] == [os.path.abspath(opts.sysroot)]
    if os.path.isdir(helper_dir):
        extra_paths += [os.path.join(helper_dir, x) for x in os.listdir(helper_dir)]
    if full:
        known = {os.path.realpath(p) for p in targets}
        for p in extra_paths:
            if p not in targets and os.path.isfile(p) and os.path.realpath(p) not in known:
                ft = macho.sniff(p)
                if ft is not None:
                    targets[p] = ft
                    known.add(os.path.realpath(p))
    progress.log("discovery done in %s: %d files, %d Mach-O targets, %d scripts, %d dirs pruned%s"
                 % (_fmt_dur(time.time() - progress.phase_start), dstats.get("files", 0), len(targets), len(scripts),
                    dstats.get("pruned", 0), (", %d cloud-only files not downloaded" % dstats["skipped_cloud"])
                    if dstats.get("skipped_cloud") else ""))
    progress.start("3/4 analysis", "%d binaries with %d workers" % (len(targets), opts.jobs))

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
        known = {f.get("realpath") or f["path"] for f in results}
        missing = {}  # real path -> path: a program may serve several jobs, or be reached through a symlink
        for p in (j["program"] for j in ctx.launchd):
            if p.startswith("/") and os.path.isfile(p) and os.path.realpath(p) not in known \
                    and macho.sniff(p) is not None:
                missing.setdefault(os.path.realpath(p), p)
        if missing:
            results += _analyze_all(list(missing.values()), ctx.principal, opts, progress)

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

    progress.log("analysis done in %s" % _fmt_dur(time.time() - progress.phase_start))
    progress.start("4/4 rules", "joining context, evaluating %d rules, writing %s" % (len(rules.RULES), opts.output))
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
            progress.tick("rules + storage", done=i + 1, total=len(results))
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
    listeners = {("launchd", surface._short(os.path.realpath(j["program"]) if j["program"] and opts.sysroot == "/" else j["program"],
                                            opts.sysroot) or j["label"]) + x
                 for j in ctx.launchd for x in surface.job_listeners(j)}
    listeners |= {("seen open",) + x for x in ctx.listeners}
    surface_counts = surface.store(con, surface.read_profiles(surface_files["profile"], opts.sysroot),
                                   surface.read_drivers(surface_files["driver"], opts.sysroot), listeners)
    progress.log("surface: %(profiles)d sandbox profiles (%(rules)d rules), %(drivers)d driver classes, "
                 "%(listeners)d network listeners" % surface_counts)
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
    if "SCRIPT-ROOT-UNSAFE" not in opts.disabled_rules:
        for x in root_script_findings(ctx):
            counts[x[1].severity] += 1
            db.insert_findings(con, None, x[0], [x[1].to_dict()])
    try:
        from . import sipgraph
        g = sipgraph.build(con, sysroot=opts.sysroot)
        progress.log("SIP inheritance graph: %d heritable roots, %d inheritors, %d inherited findings"
                     % (len(g["roots"]), len(g["inheritors"]), len(g["findings"])))
        counts = {k: 0 for k in counts}
        for sev, n in con.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity"):
            counts[sev] = n
    except Exception as exc:  # never lose a scan because of the graph
        ctx.warnings.append("sip graph: %s" % exc)
    if getattr(progress, "pool_broken", False):
        ctx.warnings.append("worker pool failed; analysed in-process (single-threaded). If you ran a custom "
                            "launcher, make sure it guards main() with `if __name__ == \"__main__\":`.")
    elapsed = time.time() - t0
    meta = {"tool_version": __version__, "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)),
            "elapsed_seconds": round(elapsed, 1), "roots": opts.roots, "principal": ctx.principal.name,
            "principal_uid": ctx.principal.uid, "ran_as_uid": os.getuid(), "os": ctx.os,
            "warnings": ctx.warnings, "binaries": len([r for r in results if "filetype" in r]),
            "findings": counts, "launchd_jobs": len(ctx.launchd), "tcc_rows": len(ctx.tcc_rows),
            "include_libraries": opts.include_libraries, "sysroot": opts.sysroot,
            "surface": surface_counts, "live": offline is False and opts.processes}
    for k, v in meta.items():
        db.set_meta(con, k, v)
    con.commit()
    con.close()
    progress.log("scan finished in %.1fs: %d binaries, findings %s -> %s"
                 % (elapsed, meta["binaries"], counts, opts.output))
    return meta


SCRIPT_PATH_RE = re.compile(r"\"(/[^\"$`]+)\"|'(/[^']+)'|(?<![\w$}.~/\"'])(/(?:[\w.@+/-]|\\ )+)")
SHELLS = ("/sh", "/bash", "/zsh", "/dash", "/ksh")


def root_script_findings(ctx: system.SystemContext) -> List[Tuple[str, rules.Finding]]:
    """Read the shell scripts that root launchd jobs run: known mistakes, and programs or files they name that
    the attacker can replace."""
    base = ctx.principal.base
    jobs: Dict[str, List[Dict[str, Any]]] = {}
    for j in ctx.launchd:
        if j["user"] != "root" or "daemon" not in j["domain"]:
            continue
        shell = j["program"].endswith(SHELLS)
        for p in [j["program"]] + ([a for a in j["program_args"][1:]] if shell else []):
            p = system.rooted(base, p)
            if p.startswith("/") and os.path.isfile(p):
                jobs.setdefault(p, []).append(j)
    out = []
    for p, js in sorted(jobs.items()):
        try:
            with open(p, "rb") as fh:
                data = fh.read(pkgscan.MAX_SCRIPT)
        except OSError:
            continue
        head = data[:80].split(b"\n")[0]
        if b"\x00" in data[:4096] or not (head.startswith(b"#!") and b"sh" in head or p.endswith((".sh", ".zsh", ".bash"))):
            continue
        text = data.decode("utf-8", "replace")
        issues = pkgscan.lint(text, installer=False)
        for n, line in pkgscan.code_lines(text):
            for m in SCRIPT_PATH_RE.finditer(line):
                named = (m.group(1) or m.group(2) or m.group(3)).replace("\\ ", " ")
                if named.startswith(("/dev/", "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/")):
                    continue  # the lint already covers shared folders
                target = system.rooted(base, named)
                ok, why = (system.can_write_file(target, ctx.principal) if os.path.isfile(target) else (False, ""))
                if ok:
                    issues.append({"kind": "writable-path", "severity": "high", "line": n, "code": line.strip()[:300],
                                   "issue": "uses %s, which the attacker can change (%s)" % (named, why)})
        issues = [i for i in issues if i["severity"] != "low"]
        if issues:
            out.append((p, patterns.script_finding(p, js, issues)))
    return out


def _analyze_serial(paths: List[str], principal, sysroot: str, progress: Progress, total: int,
                    done: int = 0) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for p in paths:
        out.append(_worker((p, principal, sysroot)))
        done += 1
        progress.tick(os.path.basename(p), done=done, total=total)
    return out


def _analyze_all(paths: List[str], principal, opts: ScanOptions, progress: Progress) -> List[Dict[str, Any]]:
    total = len(paths)
    if opts.jobs <= 1 or total < 50:
        return _analyze_serial(paths, principal, opts.sysroot, progress, total)
    results: List[Dict[str, Any]] = []
    # MACHAWKEYE_MP_START forces the multiprocessing start method ("spawn"/"fork"/
    # "forkserver"). macOS defaults to "spawn"; setting it lets CI exercise that path
    # on Linux. Default (None) keeps each platform's own default.
    import multiprocessing
    _start = os.environ.get("MACHAWKEYE_MP_START") or None
    mp_ctx = multiprocessing.get_context(_start) if _start else None
    try:
        with ProcessPoolExecutor(max_workers=opts.jobs, mp_context=mp_ctx) as ex:
            futs = {ex.submit(_worker, (p, principal, opts.sysroot)): p for p in paths}
            for i, fut in enumerate(as_completed(futs)):
                r = fut.result()  # a crashed worker raises here; a bad file is caught inside _worker
                results.append(r)
                progress.tick(os.path.basename(r.get("path", "")), done=i + 1, total=total)
        return results
    except BrokenProcessPool as exc:
        # The worker pool died (e.g. a launcher without an `if __name__ == "__main__"`
        # guard under the "spawn" start method). Rather than report a bogus empty scan,
        # fall back to analysing the not-yet-done paths in this process.
        done_paths = {r.get("path") for r in results}
        remaining = [p for p in paths if p not in done_paths]
        progress.log("worker pool failed (%s); finishing %d/%d binaries in-process"
                     % (type(exc).__name__, len(remaining), total))
        setattr(progress, "pool_broken", True)
        results += _analyze_serial(remaining, principal, opts.sysroot, progress, total, done=len(results))
        return results
