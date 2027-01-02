"""Bundle (.app/.xpc/.appex...) helpers: Info.plist attack surface, embedded
XPC services / launchd jobs, privileged helpers and Electron fuses."""
from __future__ import annotations

import mmap
import os
import plistlib
from functools import lru_cache
from typing import Any, Dict, List, Optional

from .knowledge import ELECTRON_FUSES

BUNDLE_EXTS = (".app", ".xpc", ".appex", ".bundle", ".framework", ".plugin", ".kext",
               ".systemextension", ".prefPane", ".saver", ".qlgenerator", ".mdimporter")
FUSE_SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"


def enclosing_bundle(path: str) -> str:
    """Outermost-first search for the closest bundle directory containing ``path``."""
    p = os.path.dirname(path)
    best = ""
    while p and p != "/":
        if p.endswith(BUNDLE_EXTS) and (os.path.isfile(os.path.join(p, "Contents", "Info.plist"))
                                         or os.path.isfile(os.path.join(p, "Info.plist"))
                                         or os.path.isfile(os.path.join(p, "Resources", "Info.plist"))):
            best = p
            break
        p = os.path.dirname(p)
    return best


def outermost_app(path: str) -> str:
    """The top-level .app a path lives in (for nested helpers / XPC services)."""
    parts = path.split("/")
    for i, part in enumerate(parts):
        if part.endswith(".app"):
            return "/".join(parts[:i + 1])
    return ""


def _info_plist_path(bundle: str) -> Optional[str]:
    for cand in (os.path.join(bundle, "Contents", "Info.plist"), os.path.join(bundle, "Info.plist"),
                 os.path.join(bundle, "Resources", "Info.plist")):
        if os.path.isfile(cand):
            return cand
    return None


def _load_plist(path: str) -> Dict[str, Any]:
    try:
        with open(path, "rb") as fh:
            v = plistlib.load(fh)
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def read_electron_fuses(framework_binary: str) -> Dict[str, str]:
    """Return {fuse: enabled|disabled|removed} from an Electron Framework binary."""
    try:
        with open(framework_binary, "rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                i = mm.find(FUSE_SENTINEL)
                if i == -1:
                    return {}
                p = i + len(FUSE_SENTINEL)
                _version, length = mm[p], mm[p + 1]
                wire = mm[p + 2:p + 2 + length]
            finally:
                mm.close()
    except (OSError, ValueError, IndexError):
        return {}
    out = {}
    for idx, b in enumerate(wire):
        name = ELECTRON_FUSES[idx] if idx < len(ELECTRON_FUSES) else "fuse_%d" % idx
        out[name] = {0x31: "enabled", 0x30: "disabled", 0x72: "removed"}.get(b, "unknown")
    return out


def _electron_framework_binary(bundle: str) -> Optional[str]:
    fw = os.path.join(bundle, "Contents", "Frameworks", "Electron Framework.framework")
    for cand in (os.path.join(fw, "Electron Framework"),
                 os.path.join(fw, "Versions", "A", "Electron Framework"),
                 os.path.join(fw, "Versions", "Current", "Electron Framework")):
        if os.path.isfile(cand):
            return cand
    return None


@lru_cache(maxsize=4096)
def bundle_info(bundle: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {"path": bundle}
    ipath = _info_plist_path(bundle)
    pl = _load_plist(ipath) if ipath else {}
    info["bundle_id"] = str(pl.get("CFBundleIdentifier", ""))
    info["name"] = str(pl.get("CFBundleName", "") or os.path.basename(bundle))
    info["version"] = str(pl.get("CFBundleShortVersionString", "") or pl.get("CFBundleVersion", ""))
    info["executable"] = str(pl.get("CFBundleExecutable", ""))
    schemes: List[str] = []
    for t in pl.get("CFBundleURLTypes") or []:
        if isinstance(t, dict):
            schemes.extend(str(s) for s in (t.get("CFBundleURLSchemes") or []))
    info["url_schemes"] = sorted(set(schemes))
    doc_types: List[str] = []
    for t in pl.get("CFBundleDocumentTypes") or []:
        if isinstance(t, dict):
            doc_types.extend(str(s) for s in (t.get("LSItemContentTypes") or []))
            doc_types.extend("." + str(s) for s in (t.get("CFBundleTypeExtensions") or []))
    info["document_types"] = sorted(set(doc_types))[:200]
    info["exported_utis"] = [str(u.get("UTTypeIdentifier")) for u in (pl.get("UTExportedTypeDeclarations") or [])
                             if isinstance(u, dict) and u.get("UTTypeIdentifier")]
    info["privileged_executables"] = pl.get("SMPrivilegedExecutables") or {}
    info["authorized_clients"] = pl.get("SMAuthorizedClients") or []
    usage = {k: str(v) for k, v in pl.items() if k.startswith("NS") and k.endswith("UsageDescription")}
    info["usage_descriptions"] = usage
    info["is_background_only"] = bool(pl.get("LSUIElement") or pl.get("LSBackgroundOnly"))
    info["services"] = [str(s.get("NSMessage", "")) for s in (pl.get("NSServices") or []) if isinstance(s, dict)]
    info["apple_script_enabled"] = bool(pl.get("NSAppleScriptEnabled")) or bool(pl.get("OSAScriptingDefinition"))
    ext = pl.get("NSExtension") or pl.get("EXAppExtensionAttributes")
    if isinstance(ext, dict):
        info["extension_point"] = str(ext.get("NSExtensionPointIdentifier") or ext.get("EXExtensionPointIdentifier") or "")
        attrs = ext.get("NSExtensionAttributes")
        types = [v for k, v in attrs.items() if k in ("QLSupportedContentTypes", "CSSupportedContentTypes")
                 and isinstance(v, list)] if isinstance(attrs, dict) else []
        info["extension_types"] = sorted({str(x) for v in types for x in v})
    xs = pl.get("XPCService")
    if bundle.endswith(".xpc"):
        xs = xs if isinstance(xs, dict) else {}
        # ServiceType defaults to Application: one instance per client, looked up in the client's own domain
        allowed = xs.get("_AllowedClients") or pl.get("_AllowedClients") or []
        allowed = allowed if isinstance(allowed, list) else [allowed]
        info["xpc_service"] = {"service_type": str(xs.get("ServiceType") or "Application"),
                               "join_existing_session": bool(xs.get("JoinExistingSession")),
                               "allowed_clients": [str(c) for c in allowed][:20],
                               "sandbox_profile": str(xs.get("_SandboxProfile") or ""),
                               "role_account": str(xs.get("_RoleAccount") or "")}
    # nested components
    contents = os.path.join(bundle, "Contents")
    xpcs = []
    xdir = os.path.join(contents, "XPCServices")
    if os.path.isdir(xdir):
        xpcs = [os.path.join(xdir, x) for x in sorted(os.listdir(xdir)) if x.endswith(".xpc")]
    info["xpc_services"] = xpcs
    jobs = []
    for sub, domain in (("Library/LaunchDaemons", "bundle-daemon"), ("Library/LaunchAgents", "bundle-agent")):
        d = os.path.join(contents, sub)
        if os.path.isdir(d):
            jobs.extend((os.path.join(d, f), domain) for f in sorted(os.listdir(d)) if f.endswith(".plist"))
    info["embedded_launchd"] = jobs
    helpers = []
    lsd = os.path.join(contents, "Library", "LaunchServices")
    if os.path.isdir(lsd):
        helpers = [os.path.join(lsd, f) for f in sorted(os.listdir(lsd))]
    info["launchservices_helpers"] = helpers
    efw = _electron_framework_binary(bundle)
    info["is_electron"] = bool(efw)
    info["electron_fuses"] = read_electron_fuses(efw) if efw else {}
    asar = os.path.join(contents, "Resources", "app.asar")
    info["electron_asar"] = os.path.isfile(asar)
    info["electron_unpacked_app"] = os.path.isdir(os.path.join(contents, "Resources", "app"))
    return info
