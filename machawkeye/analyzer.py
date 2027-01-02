"""Per-binary static analysis (runs in worker processes).

``analyze_file`` only looks at the file itself (Mach-O, signature, perms,
dylib resolution, enclosing bundle) so it can run in parallel; system-wide
context (TCC, launchd, processes...) is joined later by the scanner.
"""
from __future__ import annotations

import os
import stat
from typing import Any, Dict, List

from . import macho
from .bundles import enclosing_bundle
from .knowledge import IMPORT_GROUPS
from .system import (Principal, can_create, can_write_file, get_acl, group_name, in_shared_cache,
                     list_xattrs, owner_name, rooted)

APPLE_CA_MARKERS = ("Apple Code Signing Certification Authority", "Software Signing",
                    "Apple iPhone OS Application Signing", "Apple System Integration")
LEAF_MARKERS = ("Developer ID Application", "Apple Development", "Apple Distribution", "Mac Developer",
                "3rd Party Mac Developer Application", "Software Signing", "iPhone Developer",
                "iPhone Distribution", "Developer ID Installer")


def _signer(certs: List[str]) -> str:
    for c in certs:
        if c.startswith(LEAF_MARKERS):
            return c
    for c in certs:
        if "Authority" not in c and "Root CA" not in c and "Timestamp" not in c:
            return c
    return ""


def _expand(path: str, exe_dir: str, loader_dir: str) -> str:
    if path.startswith("@executable_path"):
        return os.path.normpath(exe_dir + path[len("@executable_path"):])
    if path.startswith("@loader_path"):
        return os.path.normpath(loader_dir + path[len("@loader_path"):])
    return path


def resolve_dylibs(binary: str, sl: macho.Slice, who: Principal, main_exe: str = "",
                   sysroot: str = "/") -> List[Dict[str, Any]]:
    """Resolve every linked dylib and decide if a user could plant/replace it."""
    live = not sysroot or sysroot == "/"
    exe_dir = os.path.dirname(main_exe or binary)
    loader_dir = os.path.dirname(binary)
    rpaths = [_expand(r, exe_dir, loader_dir) for r in sl.rpaths]
    out = []
    for ref in sl.dylibs:
        raw = ref.name
        relative = raw.startswith(("@executable_path", "@loader_path"))
        if raw.startswith("@rpath/"):
            relative = any(r.startswith(("@executable_path", "@loader_path")) or not r.startswith("/")
                           for r in sl.rpaths)
            rest = raw[len("@rpath"):]
            cands = [rooted(sysroot, os.path.normpath(r + rest)) for r in rpaths if not r.startswith("@")]
        else:
            cands = [rooted(sysroot, _expand(raw, exe_dir, loader_dir))]
        entry = {"raw": raw, "kind": ref.kind, "relative": relative, "candidates": cands,
                 "resolved": "", "status": "unresolved", "hijackable": False, "reason": ""}
        for i, c in enumerate(cands):
            if os.path.exists(c):
                entry["resolved"] = c
                ok, why = can_write_file(c, who)
                if ok:
                    entry.update(status="writable", hijackable=True, reason="existing dylib replaceable: " + why)
                else:
                    entry["status"] = "ok"
                break
            orig = c[len(sysroot.rstrip("/")):] if not live and c.startswith(sysroot) else c
            if in_shared_cache(orig, live):
                entry.update(resolved=c, status="shared_cache")
                break
            # missing candidate: planted file would be loaded first (rpath order)
            ok, why = can_create(c, who)
            if ok:
                later = any(os.path.exists(x) for x in cands[i + 1:])
                entry.update(resolved=c, status="creatable", hijackable=True,
                             reason=("@rpath candidate #%d searched before the real dylib; " % (i + 1) if later
                                     else "missing dylib; ") + why)
                break
        else:
            if cands and entry["status"] == "unresolved":
                entry["status"] = "missing"
                entry["resolved"] = cands[0]
        out.append(entry)
    return out


def analyze_file(path: str, who: Principal, sysroot: str = "/") -> Dict[str, Any]:
    f: Dict[str, Any] = {"path": path, "errors": []}
    try:
        st = os.lstat(path)
    except OSError as exc:
        f["errors"].append(str(exc))
        return f
    f.update(
        realpath=os.path.realpath(path), size=st.st_size, uid=st.st_uid, gid=st.st_gid,
        owner=owner_name(st.st_uid), group=group_name(st.st_gid), mode=oct(stat.S_IMODE(st.st_mode)),
        suid=bool(st.st_mode & stat.S_ISUID), sgid=bool(st.st_mode & stat.S_ISGID),
    )
    w, why = can_write_file(path, who)
    f["writable"], f["writable_reason"] = w, why
    f["xattrs"] = list_xattrs(path)
    f["acl"] = get_acl(path)

    try:
        mo = macho.parse(path)
    except (macho.MachOError, OSError, ValueError) as exc:
        f["errors"].append("macho: %s" % exc)
        return f
    sl = mo.preferred
    f.update(
        filetype=sl.filetype_name, archs=mo.archs, is_fat=mo.is_fat, pie=sl.is_pie,
        platform=sl.platform, min_os=sl.min_os, sdk=sl.sdk, encrypted=sl.encrypted,
        restrict_segment=any(s.has_restrict_segment for s in mo.slices),
        dyld_environment=sl.dyld_environment, rpaths=sl.rpaths, uuid=sl.uuid,
        xpc_selectors=sl.xpc_selectors, objc_markers=sl.objc_markers, interesting_strings=sl.interesting_strings,
        path_strings=sl.path_strings, tmp_uses=sl.tmp_uses,
        env_strings=sl.env_strings, env_uses=sl.env_uses, path_check_calls=sl.path_check_calls,
        requirement_calls=sl.requirement_calls, asks_root=sl.asks_root, checks_mount=sl.checks_mount, location_keys=sl.location_keys,
        entitlement_checks=sl.entitlement_checks, plugin_strings=sl.plugin_strings,
        requirement_strings=sl.requirement_strings, mentions_quarantine=sl.mentions_quarantine,
        embedded_info_plist=_jsonable(sl.info_plist), embedded_launchd_plist=_jsonable(sl.launchd_plist),
    )
    f["errors"].extend(sl.errors)
    imports = set(sl.imports)
    f["imports"] = {g: sorted(imports.intersection(syms)) for g, syms in IMPORT_GROUPS.items()
                    if imports.intersection(syms)}
    f["import_count"] = len(imports)

    sig = sl.signature
    cd = sig.primary if sig else None
    f["signed"] = bool(cd)
    if cd:
        certs = sig.certificates
        f.update(
            identifier=cd.identifier, team_id=cd.team_id, cs_flags=cd.flags, cs_flag_names=cd.flag_names,
            hardened_runtime=bool(cd.flags & macho.CS_RUNTIME),
            lv_flag=bool(cd.flags & macho.CS_REQUIRE_LV),
            restrict_flag=bool(cd.flags & macho.CS_RESTRICT),
            adhoc=sig.is_adhoc, linker_signed=bool(cd.flags & macho.CS_LINKER_SIGNED),
            exec_seg=cd.exec_seg_names, cdhash=cd.cdhash, cdhashes=sig.cdhashes,
            platform_binary=cd.platform != 0,
            authorities=certs, signer=_signer(certs),
            entitlements=_jsonable(sig.entitlements), entitlements_source=sig.entitlements_source,
            launch_constraints=_jsonable(sig.launch_constraints),
        )
        f["is_apple"] = f["platform_binary"] or any(m in c for c in certs for m in APPLE_CA_MARKERS) \
            or (cd.identifier.startswith("com.apple.") and any("Apple Mac OS Application Signing" in c for c in certs))
        f["errors"].extend(sig.errors)
    else:
        f.update(identifier="", team_id="", cs_flags=0, cs_flag_names=[], hardened_runtime=False,
                 lv_flag=False, restrict_flag=False, adhoc=False, linker_signed=False, exec_seg=[],
                 cdhash="", cdhashes=[], platform_binary=False, authorities=[], signer="",
                 entitlements={}, entitlements_source="", launch_constraints={}, is_apple=False)
    bundle = enclosing_bundle(path)
    f["bundle"] = bundle
    main_exe = ""
    if bundle and "/Contents/" in path:
        # @executable_path of a framework/xpc inside an app is the app's main executable
        main_exe = path
    try:
        f["dylibs"] = resolve_dylibs(path, sl, who, main_exe, sysroot)
    except Exception as exc:  # never let one weird binary kill the scan
        f["dylibs"] = []
        f["errors"].append("dylibs: %s" % exc)
    return f


def _jsonable(o):
    """Make plist values (bytes, datetime) JSON serialisable."""
    if isinstance(o, dict):
        return {str(k): _jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_jsonable(v) for v in o]
    if isinstance(o, (bytes, bytearray)):
        return o.hex()
    if isinstance(o, (str, int, float, bool)) or o is None:
        return o
    return str(o)
