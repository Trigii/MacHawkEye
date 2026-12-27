"""Published macOS vulnerabilities, grouped by the way they were found.

Every entry was read in the write-up it links to. ``rules`` are the MacHawkEye
rules (or commands) that look for the same shape today. ``found`` says how the
researchers got there when the write-up tells it, and is empty when it does not.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple


@dataclass(frozen=True)
class Case:
    id: str          # CVE, or a name when there is none
    what: str        # component and root cause
    found: str       # how it was found, "" when the write-up does not say
    url: str


@dataclass(frozen=True)
class Method:
    id: str
    title: str
    question: str               # what to ask of a program
    false_lead: str             # what usually makes it a false lead
    rules: Tuple[str, ...]
    cases: Tuple[Case, ...]


_MS = "https://www.microsoft.com/en-us/security/blog/"
_JH = "https://jhftss.github.io/"

METHODS: Tuple[Method, ...] = (
    Method(
        "sip-children", "Follow what a SIP-capable process starts",
        "Which programs, scripts and interpreters does it run, and can root change any of them, their environment "
        "or their startup files?",
        "The child drops the right before running (csops clears CS_INSTALLER), or lives in a SIP-protected folder.",
        ("SIP-HERITABLE-SPAWN", "SIP-INHERITOR-INTERPRETER", "SIP-INHERITOR-WRITABLE", "SIP-ROOT-INPUT", "sipgraph",
         "watch"),
        (Case("CVE-2021-30892", "system_installd runs package scripts with zsh, which reads /etc/zshenv (Shrootless)",
              "Reviewed every child process of the daemon that holds the heritable entitlement",
              "https://www.microsoft.com/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-"
              "that-could-bypass-system-integrity-protection/"),
         Case("CVE-2023-32369", "systemmigrationd runs bash and perl, which obey BASH_ENV and PERL5OPT (Migraine)",
              "Hunted process events: children of systemmigrationd grouped by file name",
              _MS + "2023/05/30/new-macos-vulnerability-migraine-could-bypass-system-integrity-protection"),
         Case("CVE-2024-44243", "storagekitd runs tools from /Library/Filesystems bundles, which root can write",
              "Alerted on children of entitled daemons whose path is outside the system folders",
              _MS + "2025/01/13/analyzing-cve-2024-44243/"))),
    Method(
        "packages", "Read the scripts of installer packages in bulk",
        "Does a script that runs as root, or with SIP rights, trust $USER, a fixed temp path or the target volume?",
        "PackageKit lists the script among those that lose SIP rights or are rewritten before running.",
        ("pkg", "SCRIPT-ROOT-UNSAFE"),
        (Case("CVE-2024-44253", "RecoveryHDUpdate.pkg works in predictable paths under /tmp",
              "Collected about 10,000 packages from the software catalog, kept 300-400 with scripts and read them",
              "https://www.iru.com/blog/finding-vulnerabilities-in-apple-packages"),
         Case("CVE-2024-44196", "CanonLaser_FCore.pkg writes to a fixed file in /tmp that can be a symlink",
              "Same package collection", "https://www.iru.com/blog/finding-vulnerabilities-in-apple-packages"),
         Case("CVE-2023-38609", "Remote Desktop Admin script passes $USER, set by the caller, to a root command",
              "Read only the table of contents of each package, unpacked the scripts and removed duplicates",
              "https://www.l3harris.com/newsroom/editorial/2024/03/breaking-sip-apple-signed-packages"),
         Case("CVE-2022-22583", "system_installd ran scripts from a folder in /tmp",
              "Watched processes while installing an Apple-signed package, then reversed what created the folder",
              "https://www.trendmicro.com/en/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html"))),
    Method(
        "path-race", "Look for a path that is checked first and used later",
        "Does privileged code check a path (stat, access, sandbox_check) and then act on the same path, and can a "
        "parent folder be swapped in between?",
        "The code opens with O_NOFOLLOW_ANY and keeps working on the descriptor (fstat, fchflags).",
        ("FS-TMP-RACE", "SIP-FLAG-OPS", "IPC-MOUNT-RACE", "fstrace"),
        (Case("CVE-2022-26688 and eight more", "PackageKit's shove follows links in the destination or its parents",
              "Reversed the function and, after each patch, asked which link check was still missing",
              _JH + "Endless-Exploits"),
         Case("CVE-2024-54566", "copyfile checks the type of the source and opens it afterwards",
              "Read the open source copyfile code and the warning in its man page", _JH + "Exploiting-the-Impossible/"),
         Case("CVE-2023-42942", "xpcroleaccountd verifies a copied bundle whose source was a symlink",
              "Reversed the service and studied the time between copy and check",
              _JH + "CVE-2023-42942-xpcroleaccountd-Root-Privilege-Escalation/"),
         Case("CVE-2024-44175", "diskarbitrationd checks the mount point once and mounts later without nofollow",
              "Audited again a daemon that already had bugs", "https://www.iru.com/blog/macos-audit-story-part1"),
         Case("CVE-2024-40855", "The mount path was cleaned in the client library, so a direct message skipped it",
              "", "https://www.iru.com/blog/macos-audit-story-part2"),
         Case("CVE-2024-27848", "storagekitd compares the owner of the path with stat and mounts later",
              "Followed the path through the checks in a debugger", "https://www.iru.com/blog/macos-audit-story-part3"))),
    Method(
        "xpc-app-domain", "List framework XPC services a sandboxed app can start",
        "Is ServiceType Application, does the listener accept everyone, and is the service less restricted than an app?",
        "The listener asks for an entitlement, or the service runs in its own sandbox and holds nothing.",
        ("XPC-SANDBOX-REACH",),
        (Case("CVE-2023-32404", "ShortcutsFileAccessHelper.xpc hands out file access to anyone",
              "Listed every .xpc inside system frameworks and read its listener", _JH + "A-New-Era-of-macOS-Sandbox-Escapes/"),
         Case("CVE-2023-42977", "PerfPowerServicesSignpostReader.xpc builds a path from an unchecked identifier",
              "Same list", _JH + "A-New-Era-of-macOS-Sandbox-Escapes/"),
         Case("CVE-2022-26712", "SystemShoveService.xpc moves files with SIP rights for any client",
              "Reviewed the PackageKit services and wrote a client",
              _JH + "CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/"),
         Case("AUHelperService", "Archive Utility helper with Full Disk Access accepted every client (beta only)", "",
              _JH + "macOS-AUHelperService-Full-TCC-Bypass/"))),
    Method(
        "client-identity", "Ask how a privileged service knows who is calling",
        "Does it identify the client by PID, by path or by a loose requirement, instead of by the audit token of the "
        "message?",
        "An entitlement of the client is required too, or the token is read inside the event handler.",
        ("XPC-CLIENT-CHECK", "XPC-PATH-CHECK", "XPC-WEAK-REQUIREMENT", "XPC-TOKEN-RACE"),
        (Case("CVE-2025-43530", "VoiceOver's scrod trusted any Apple-signed file found at the client's path",
              "Reversed the service from its launchd plist and entitlements", _JH + "CVE-2025-43530/"),
         Case("CVE-2023-32405", "smd read the connection's audit token too late",
              "Hooked xpc_connection_get_audit_token with Frida and kept the calls made outside event handlers",
              "https://book.hacktricks.xyz/macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/"
              "macos-ipc-inter-process-communication/macos-xpc/macos-xpc-connecting-process-check/"
              "macos-xpc_connection_get_audit_token-attack"),
         Case("CVE-2023-40713", "GOG Galaxy helper checks the PID and changes permissions of any path",
              "Read the launchd plist and the exposed methods of software already installed",
              "https://www.ibm.com/think/x-force/exploiting-gog-galaxy-xpc-service-privilege-escalation-macos"),
         Case("Parallels Desktop", "Root repack checks only \"anchor apple\" and runs the file later",
              "Read the write-up of an earlier bug and compared the patched versions", _JH + "Parallels-0-day/"))),
    Method(
        "decoding", "Find services that rebuild objects from what a client sends",
        "Does it use NSKeyedUnarchiver without secure coding, or evaluate an NSPredicate it received?",
        "It only decodes its own protected files, or restricts the classes it accepts.",
        ("XPC-UNSAFE-DECODE", "INJ-SAVED-STATE"),
        (Case("CVE-2021-30873", "AppKit decoded saved window state without secure coding",
              "Decompiled the initWithCoder: methods of AppKit until two of them chained",
              "https://defion.security/en/research-labs/process-injection-breaking-all-macos-security-layers-with-a-"
              "single-vulnerability/"),
         Case("CVE-2023-23530 and CVE-2023-23531", "Filters on NSPredicate received over XPC could be bypassed",
              "Started from earlier research on NSPredicate and tested what the fix still allowed",
              "https://www.trellix.com/blogs/research/trellix-advanced-research-center-discovers-a-new-privilege-"
              "escalation-bug-class-on-macos-and-ios/"))),
    Method(
        "plugins", "Match TCC entitlements with plug-in folders",
        "Does a program with TCC rights load plug-ins from a folder the attacker can write, with library validation off?",
        "Library validation is on. Since macOS 14 it is forced on programs with private TCC entitlements.",
        ("INJ-PLUGIN-DIR", "INJ-DYLIB-HIJACK", "INJ-DLOPEN"),
        (Case("CVE-2024-54527", "MediaLibraryService loads plug-ins from the user's Library with TCC manager rights",
              "Debugged why the same binary behaved differently in another folder",
              _JH + "CVE-2024-54527-MediaLibraryService-Full-TCC-Bypass/"),
         Case("CVE-2020-29621", "coreaudiod loads HAL plug-ins and can edit the TCC database", "",
              "https://i.blackhat.com/USA21/Wednesday-Handouts/US-21-Regula-20-Plus-Ways-to-Bypass-Your-macOS-Privacy-"
              "Mechanisms.pdf"),
         Case("CVE-2025-31199", "Spotlight importers in the user's Library read files protected by TCC (Sploitlight)",
              "Hunted for processes with privileged entitlements",
              _MS + "2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability"))),
    Method(
        "environment", "Collect the environment variables of entitled programs",
        "Does a variable name a file or folder that the program then writes, renames or loads?",
        "The program is a daemon, so nobody but launchd sets its environment.",
        ("ENV-PATH-CONTROL", "INJ-DYLD-INSERT", "INFO-DYLD-ENV-CMD"),
        (Case("CVE-2023-32407", "Metal writes a dump where a variable says and renames it (Music has TCC rights)", "",
              "https://book.hacktricks.xyz/macos-hardening/macos-security-and-privilege-escalation/macos-security-"
              "protections/macos-tcc/macos-tcc-bypasses"),
         Case("CVE-2023-32428", "MallocStackLogging writes a file as root where a variable says", "",
              "https://cybersecuritynews.com/20-years-old-macos-vulnerability/"),
         Case("CVE-2021-30677", "A sandboxed app chose the environment of an app started outside the sandbox",
              "Reversed the structures LaunchServices sends",
              "https://i.blackhat.com/EU-21/Wednesday/EU-21-Waisberg-Skeletons-In-The-App-Sandbox.pdf"))),
    Method(
        "entitled-tools", "Look for tools that already do what you need",
        "Can anyone run it, and does one of its options read, dump or load what the caller chooses?",
        "A launch constraint limits who starts it, or it checks the caller.",
        ("ENT-CLI-DEPUTY", "IPC-TCC-DEPUTY", "PLATFORM-NO-LAUNCH-CONSTRAINTS", "INJ-TASK-PORT", "diff"),
        (Case("CVE-2025-24204", "gcore was given the right to read the memory of any process",
              "Noticed that a tool built on gcore could dump protected processes, then read its entitlements",
              "https://www.helpnetsecurity.com/2025/09/04/macos-gcore-vulnerability-cve-2025-24204/"),
         Case("CVE-2020-9771", "mount_apfs mounted a snapshot without owners, so every file was readable", "",
              "https://i.blackhat.com/USA21/Wednesday-Handouts/US-21-Regula-20-Plus-Ways-to-Bypass-Your-macOS-Privacy-"
              "Mechanisms.pdf"),
         Case("CVE-2024-44133", "Safari's own TCC rights obey files in a folder that could be unprotected (HM Surf)",
              "Applied the home folder trick of an earlier bug to another program",
              _MS + "2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/"))),
    Method(
        "quarantine", "Check whether files keep their quarantine mark",
        "Does a program that unpacks or copies downloads put com.apple.quarantine on everything it creates?",
        "The program is sandboxed, or the library it uses sets the mark.",
        ("GK-QUARANTINE-LOSS",),
        (Case("CVE-2022-22616", "Safari's gzip unarchiver did not mark the extracted file",
              "Saw a download without the mark, then looked for the process that wrote it",
              _JH + "CVE-2022-22616-Gatekeeper-Bypass/"),
         Case("CVE-2022-42821", "An access list inside the archive forbids writing the mark (Achilles)",
              "Read the open source code that unpacks AppleDouble files",
              "https://microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-"
              "vulnerability"),
         Case("CVE-2024-22405", "The Unarchiver did not mark the root folder of an extracted app",
              "Compared the marks on each extracted item", "https://www.jamf.com/blog/gatekeeper-flaws-on-macos/"))),
    Method(
        "daemon-location", "Check where the program of each root daemon lives",
        "Is it inside an app bundle, or in any folder a user can rename, or missing after an uninstall?",
        "Every folder above the program belongs to root and nobody else can write to it.",
        ("FS-DAEMON-IN-APP", "FS-LAUNCHD-WRITABLE", "FS-WRITABLE-PRIV-BINARY"),
        (Case("VPN and updater daemons", "Root daemons whose program sits in /Applications (Mullvad, Tunnelblick...)",
              "Listed the launchd plists and the permissions of each program", "https://swarm.ptsecurity.com/?p=6347"),
         Case("CVE-2025-24099", "Package files redirected through a link placed at the path of the app",
              "Variant of the earlier PackageKit bugs", _JH + "Endless-Exploits"),
         Case("OneDrive updater", "The updater kept the permissions of the source app, so the root helper was writable",
              "", "https://www.offsec.com/blog/microsoft-onedrive-macos-local-privesc/?web_view=true"))),
    Method(
        "patch-diff", "Read the patch and look for what it left out",
        "Which programs gained a client check, a sandbox or an entitlement in this update, and which similar ones did "
        "not?",
        "",
        ("diff",),
        (Case("CVE-2021-30972", "TCC still trusted the file on disk after two earlier fixes",
              "Read earlier write-ups again and looked for variants",
              "https://i.blackhat.com/Asia-22/Friday-Materials/AS-22-Fitzl-macOS-vulnerabilities-hiding-in-plain-"
              "sight.pdf"),
         Case("CVE-2024-23253", "mscamerad-xpc: the new client check accepted an injected client",
              "Tested the fix of CVE-2023-41077", _JH + "A-New-Era-of-macOS-Sandbox-Escapes/"),
         Case("CVE-2024-44210", "storagekitd: two fixes needed opposite handling of the same path", "",
              "https://www.iru.com/blog/macos-audit-story-part3"))),
)


def methods_for(rule: str) -> List[Method]:
    return [m for m in METHODS if rule in m.rules]


def urls_for(rule: str) -> List[str]:
    out: List[str] = []
    for m in methods_for(rule):
        for c in m.cases:
            if c.url not in out:
                out.append(c.url)
    return out


def coverage(con) -> Dict[str, Dict[str, int]]:
    """Method id -> findings of its rules in a scan, by severity."""
    counts: Dict[str, Dict[str, int]] = {}
    rows = con.execute("SELECT rule, severity, COUNT(*) FROM findings WHERE status!='false-positive' "
                       "GROUP BY rule, severity").fetchall()
    for m in METHODS:
        per = counts.setdefault(m.id, {})
        for rule, sev, n in rows:
            if rule in m.rules:
                per[sev] = per.get(sev, 0) + n
    return counts


def markdown() -> str:
    """The catalogue as docs/METHODOLOGY.md."""
    out = ["# How past macOS bugs were found", "",
           "Generated by `machawkeye methods --md > docs/METHODOLOGY.md`. Edit `machawkeye/precedents.py`, not this file.",
           "", "Each section is one way of searching: what to ask of a program, what usually makes it a false lead, where "
           "MacHawkEye looks for it, and the published bugs it comes from.", ""]
    for m in METHODS:
        out += ["## %s" % m.title, "", "**Ask:** " + m.question, ""]
        if m.false_lead:
            out += ["**Usual false lead:** " + m.false_lead, ""]
        out += ["**In MacHawkEye:** " + ", ".join("`%s`" % r for r in m.rules), "",
                "| Bug | What failed | How it was found |", "|---|---|---|"]
        out += ["| [%s](%s) | %s | %s |" % (c.id, c.url, c.what, c.found or "Not told in the write-up") for c in m.cases]
        out.append("")
    return "\n".join(out)
