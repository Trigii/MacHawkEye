"""Build a synthetic macOS filesystem (sysroot) full of known-vulnerable patterns."""
import os
import plistlib
import sqlite3

import machobuilder as mb

ATTACKER_UID = 501
APPLE_CHAIN = ["Apple Root CA", "Apple Code Signing Certification Authority", "Software Signing"]
DEVID = lambda name, team: ["Apple Root CA", "Developer ID Certification Authority",
                            "Developer ID Application: %s (%s)" % (name, team)]
RUNTIME = 0x10000
FUSES = {"RunAsNode": "1", "EnableCookieEncryption": "0", "EnableNodeOptionsEnvironmentVariable": "1",
         "EnableNodeCliInspectArguments": "1", "EnableEmbeddedAsarIntegrityValidation": "0"}


def w(root, rel, data, mode=0o755, uid=0, gid=0):
    p = os.path.join(root, rel.lstrip("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(data)
    try:
        os.chown(p, uid, gid)  # chown first: it clears setuid bits
    except PermissionError:
        if uid == ATTACKER_UID:  # not root: emulate attacker ownership with world-writable bits
            mode |= 0o666
    os.chmod(p, mode)
    return p


def plist(root, rel, obj, mode=0o644, uid=0):
    return w(root, rel, plistlib.dumps(obj), mode, uid)


def mkdir(root, rel, mode=0o755, uid=0, gid=0):
    p = os.path.join(root, rel.lstrip("/"))
    os.makedirs(p, exist_ok=True)
    try:
        os.chown(p, uid, gid)
    except PermissionError:
        if uid == ATTACKER_UID:
            mode |= 0o777
    os.chmod(p, mode)
    return p


def build(root, variant=1):
    # make every directory root-owned 0755 by default
    os.chmod(root, 0o755)
    plist(root, "/System/Library/CoreServices/SystemVersion.plist",
          {"ProductName": "macOS", "ProductVersion": "26.%d" % variant, "ProductBuildVersion": "25X%d" % variant})

    # 1) Apple daemon: TCC FDA + LV disabled + @rpath dylib searched first in a user-writable dir
    mkdir(root, "/usr/local", 0o755, ATTACKER_UID, 20)  # homebrew style: user owns /usr/local
    w(root, "/usr/libexec/tccdeputyd", mb.build(
        dylibs=[("@rpath/Plugin.dylib", "load"), ("/usr/lib/libSystem.B.dylib", "load")],
        rpaths=["/usr/local/lib/tccdeputy", "/usr/lib/tccdeputy"],
        imports=["_xpc_connection_create_mach_service", "_xpc_connection_get_audit_token", "_dlopen"],
        identifier="com.apple.tccdeputyd", platform=0x0e, cs_flags=RUNTIME, cms_cns=APPLE_CHAIN,
        entitlements={"com.apple.private.tcc.allow": ["kTCCServiceSystemPolicyAllFiles"],
                      "com.apple.security.cs.disable-library-validation": True}))
    w(root, "/usr/lib/tccdeputy/Plugin.dylib", mb.build(filetype=6, identifier="Plugin"), 0o644)
    plist(root, "/System/Library/LaunchDaemons/com.apple.tccdeputyd.plist",
          {"Label": "com.apple.tccdeputyd", "Program": "/usr/libexec/tccdeputyd",
           "MachServices": {"com.apple.tccdeputyd.xpc": True}})

    # 2) Apple binary with heritable SIP bypass that spawns children
    w(root, "/usr/bin/sipper", mb.build(
        imports=["_posix_spawn", "_execve"], identifier="com.apple.sipper", platform=0x0e, cs_flags=RUNTIME,
        cms_cns=APPLE_CHAIN, entitlements={"com.apple.rootless.install.heritable": True},
        cstrings=["/usr/bin/perl", "/tmp/sipper.pl"]))

    # 3) Apple binary with get-task-allow + accessibility
    w(root, "/usr/bin/legacytool", mb.build(
        identifier="com.apple.legacytool", platform=0x0e, cs_flags=RUNTIME | 0x4, cms_cns=APPLE_CHAIN,
        entitlements={"com.apple.security.get-task-allow": True,
                      "com.apple.private.tcc.allow": ["kTCCServiceAccessibility"]}, launch_constraints=True))

    # 4) Third-party privileged helper: PID based XPC check, shell, /tmp usage, writable launchd plist
    w(root, "/Library/PrivilegedHelperTools/com.vendor.helper", mb.build(
        imports=["_OBJC_CLASS_$_NSXPCListener", "_system", "_chmod"],
        selectors=["listener:shouldAcceptNewConnection:", "processIdentifier", "runCommand:withReply:",
                   "installPackageAtPath:withReply:", "versionWithReply:"],
        cstrings=["/tmp/vendor_helper.log", "/bin/sh -c"],
        info_plist={"CFBundleIdentifier": "com.vendor.helper", "SMAuthorizedClients": ["identifier com.vendor.app"]},
        identifier="com.vendor.helper", team="VNDR123456", cs_flags=RUNTIME, cms_cns=DEVID("Vendor", "VNDR123456")))
    plist(root, "/Library/LaunchDaemons/com.vendor.helper.plist",
          {"Label": "com.vendor.helper", "Program": "/Library/PrivilegedHelperTools/com.vendor.helper",
           "MachServices": {"com.vendor.helper": True}}, 0o644, ATTACKER_UID)

    # 5) Third-party root daemon running a world-writable script
    w(root, "/Library/Application Support/Vendor/update.sh", b"#!/bin/sh\necho update\n", 0o777)
    plist(root, "/Library/LaunchDaemons/com.vendor.updater.plist",
          {"Label": "com.vendor.updater",
           "ProgramArguments": ["/bin/sh", "/Library/Application Support/Vendor/update.sh"], "RunAtLoad": True})

    # 6) Electron app with dangerous fuses and camera/screen TCC grants
    app = "/Applications/Chat.app/Contents"
    plist(root, app + "/Info.plist", {"CFBundleIdentifier": "com.chat.app", "CFBundleExecutable": "Chat",
                                      "CFBundleName": "Chat", "CFBundleShortVersionString": "1.2.3",
                                      "CFBundleURLTypes": [{"CFBundleURLSchemes": ["chat"]}],
                                      "NSCameraUsageDescription": "video calls"})
    w(root, app + "/MacOS/Chat", mb.build(identifier="com.chat.app", team="CHAT123456", cs_flags=RUNTIME,
                                          cms_cns=DEVID("Chat Inc", "CHAT123456"),
                                          entitlements={"com.apple.security.cs.allow-jit": True}))
    wire = "".join(FUSES.values()).encode()
    w(root, app + "/Frameworks/Electron Framework.framework/Electron Framework",
      b"\x00" * 64 + b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX" + bytes([1, len(wire)]) + wire + b"\x00" * 64, 0o644)
    w(root, app + "/Resources/app.asar", b"asar", 0o644)

    # 7) Third-party app without hardened runtime + Full Disk Access granted in TCC.db
    app2 = "/Applications/Notes2.app/Contents"
    plist(root, app2 + "/Info.plist", {"CFBundleIdentifier": "com.notes2.app", "CFBundleExecutable": "Notes2"})
    w(root, app2 + "/MacOS/Notes2", mb.build(identifier="com.notes2.app", cs_flags=0x2 | 0x20000,
                                             dylibs=[("@executable_path/../Frameworks/Sync.framework/Sync", "load")]))

    # 8) third-party setuid root calling system()
    w(root, "/usr/local/bin/suidtool", mb.build(imports=["_system", "_setuid"], identifier="suidtool",
                                                cs_flags=0x2), 0o4755)

    # 9) Sandboxed app with mach-lookup exceptions
    app3 = "/Applications/Box.app/Contents"
    plist(root, app3 + "/Info.plist", {"CFBundleIdentifier": "com.box.app", "CFBundleExecutable": "Box"})
    ents = {"com.apple.security.app-sandbox": True,
            "com.apple.security.temporary-exception.mach-lookup.global-name": ["com.apple.tccdeputyd.xpc"]}
    if variant > 1:
        ents["com.apple.private.tcc.manager"] = True  # new dangerous entitlement for diff tests
    w(root, app3 + "/MacOS/Box", mb.build(identifier="com.box.app", team="BOX1234567", cs_flags=RUNTIME,
                                          cms_cns=DEVID("Box", "BOX1234567"), entitlements=ents))

    # 10) Sandbox profiles, a driver, a socket and a link handler; version 2 adds surface to each
    new = variant > 1
    prof = "/System/Library/Sandbox/Profiles/"
    w(root, prof + "application.sb", ("""(version 1)
        ; (allow mach-lookup (global-name "com.apple.commented-out"))
        (deny default) (import "common.sb")
        (allow mach-lookup (global-name "com.apple.one" %s))
        (if (entitlement "com.apple.security.device.camera") (allow mach-lookup (global-name "com.apple.camera-example")))
        %s""" % ('"com.apple.tccdeputyd.xpc"' if new else "",
                 '(allow iokit-open-user-client (iokit-user-client-class "NewUserClient"))' if new else "")).encode(), 0o644)
    w(root, prof + "common.sb", b'(define (reader p) (allow file-read* (subpath p)))\n(reader "/usr/share")\n'
      + (b"" if new else b'(allow file-write* (regex #"^/private/tmp/x\\.[a-z]+$"))'), 0o644)
    # the same profile, moved into a cryptex by the update
    w(root, ("/System/Cryptexes/OS" if new else "") + "/System/Library/Frameworks/WebKit.framework/Versions/A/Resources/"
      "com.apple.WebProcess.sb", b'(deny default)(allow mach-lookup (global-name "com.apple.web1"%s))'
      % (b' "com.apple.web2"' if new else b""), 0o644)
    w(root, "/System/Library/Frameworks/WebKit.framework/Versions/A/Resources/com.apple.WebKit.GPUProcess.sb", b"""
        (deny default) (import "common.sb") (define (service n) (allow mach-lookup (global-name n)))
        (service "com.apple.system_installd") (allow mach-lookup (global-name "com.apple.web1"))
        (deny mach-lookup (global-name "com.apple.web1"))
        (with-filter (iokit-registry-entry-class "OldDriver") (allow iokit-open-service))
        (allow iokit-open-user-client (require-all (iokit-user-client-class "OldUserClient")
            (require-not (iokit-user-client-class "NotThisOne"))))""", 0o644)
    persons = {"a": {"IOClass": "OldDriver", "IOProviderClass": "IOResources", "IOUserClientClass": "OldUserClient"}}
    if new:
        persons["b"] = {"IOClass": "OldDriver", "IOUserClientClass": "NewUserClient"}
    plist(root, "/System/Library/Extensions/Fake.kext/Contents/Info.plist",
          {"CFBundleIdentifier": "com.apple.driver.Fake", "IOKitPersonalities": persons})
    socks = {"Old": {"SockServiceName": "631", "SockNodeName": "localhost"}, "Unix": {"SockPathName": "/var/run/x"}}
    if new:
        socks["New"] = [{"SockServiceName": "5900", "SockType": "stream"}]
    plist(root, "/System/Library/LaunchDaemons/com.apple.netd.plist",
          {"Label": "com.apple.netd", "Program": "/usr/libexec/tccdeputyd", "Sockets": socks})
    viewer = "/System/Applications/Viewer.app/Contents"
    plist(root, viewer + "/Info.plist", {
        "CFBundleIdentifier": "com.apple.viewer", "CFBundleExecutable": "Viewer",
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["view"] + (["view-remote"] if new else [])}]})
    w(root, viewer + "/MacOS/Viewer", mb.build(identifier="com.apple.viewer", platform=0x0e, cs_flags=RUNTIME,
                                               cms_cns=APPLE_CHAIN))

    # programs that receive messages from outside, and one that draws files nobody opened
    w(root, "/usr/libexec/messagesd", mb.build(identifier="com.apple.messagesd", platform=0x0e, cs_flags=RUNTIME,
                                               cms_cns=APPLE_CHAIN, entitlements={
                                                   "com.apple.private.ids.messaging": ["com.apple.x"],
                                                   "com.apple.private.aps-connection-initiate": True}))
    prev = viewer + "/PlugIns/Preview.appex/Contents"
    plist(root, prev + "/Info.plist", {
        "CFBundleIdentifier": "com.apple.viewer.preview", "CFBundleExecutable": "Preview", "NSExtension": {
            "NSExtensionPointIdentifier": "com.apple.quicklook.preview",
            "NSExtensionAttributes": {"QLSupportedContentTypes": ["com.x.doc"]}}})
    w(root, prev + "/MacOS/Preview", mb.build(identifier="com.apple.viewer.preview", platform=0x0e, cs_flags=RUNTIME,
                                              cms_cns=APPLE_CHAIN, entitlements={"com.apple.security.app-sandbox": True}))

    # 11) Floro-style SIP inheritance: heritable installer daemon -> framework helper that clears flags
    pk = "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A"
    w(root, pk + "/PackageKit", mb.build(filetype=6, identifier="com.apple.PackageKit", platform=0x0e,
                                         cms_cns=APPLE_CHAIN), 0o644)
    w(root, "/usr/libexec/system_installd", mb.build(
        dylibs=[(pk + "/PackageKit", "load"), ("/usr/lib/libSystem.B.dylib", "load")],
        imports=["_posix_spawn", "_xpc_connection_create_mach_service"], cstrings=["shove", "/usr/bin/perl"],
        identifier="com.apple.system_installd", platform=0x0e, cs_flags=RUNTIME, cms_cns=APPLE_CHAIN,
        entitlements={"com.apple.rootless.install.heritable": True}))
    w(root, pk + "/Resources/shove", mb.build(
        imports=["_chflags", "_removexattr", "_lchown", "_rename"], cstrings=["com.apple.rootless", "restricted"],
        identifier="com.apple.shove", platform=0x0e, cs_flags=RUNTIME, cms_cns=APPLE_CHAIN))
    # same framework, never referenced by name: must NOT become an inheritor
    w(root, pk + "/Resources/unreferenced_tool", mb.build(
        imports=["_chflags"], identifier="com.apple.unref", platform=0x0e, cs_flags=RUNTIME, cms_cns=APPLE_CHAIN))
    # flag ops but no SIP power at all: must NOT raise SIP-FLAG-OPS
    w(root, "/usr/bin/chflagger", mb.build(imports=["_chflags", "_removexattr"], identifier="com.apple.chflagger",
                                           platform=0x0e, cs_flags=RUNTIME, cms_cns=APPLE_CHAIN))
    w(root, "/usr/bin/perl", mb.build(identifier="com.apple.perl", platform=0x0e, cs_flags=RUNTIME,
                                      cms_cns=APPLE_CHAIN))
    # heritable daemon living in its framework's Resources with an unnamed sibling helper (sibling edge, low)
    sk = "/System/Library/PrivateFrameworks/StorageKitX.framework/Versions/A/Resources/"
    # like the real system_installd: no spawn import of its own (it goes through its framework / shared cache)
    w(root, sk + "skxd", mb.build(imports=["_xpc_main"], identifier="com.apple.skxd", platform=0x0e,
                                  cs_flags=RUNTIME, cms_cns=APPLE_CHAIN,
                                  entitlements={"com.apple.rootless.install.heritable": True}))
    w(root, sk + "flagtool", mb.build(imports=["_chflags"], identifier="com.apple.flagtool", platform=0x0e,
                                      cs_flags=RUNTIME, cms_cns=APPLE_CHAIN))
    # a CLI client that talks to the daemon (trigger discovery must find it)
    w(root, "/usr/sbin/installer", mb.build(imports=["_xpc_connection_create_mach_service"],
                                            cstrings=["com.apple.system_installd"], identifier="com.apple.installer",
                                            platform=0x0e, cs_flags=RUNTIME, cms_cns=APPLE_CHAIN))
    plist(root, "/System/Library/LaunchDaemons/com.apple.system_installd.plist",
          {"Label": "com.apple.system_installd", "Program": "/usr/libexec/system_installd",
           "MachServices": {"com.apple.system_installd": True}})

    # 12) framework XPC services: one open to everybody, one that checks an entitlement, one sandboxed
    for name, imports, svc in (("Open", [], {"ServiceType": "Application"}),
                               ("Checked", ["_xpc_connection_copy_entitlement_value"], {"ServiceType": "Application"}),
                               ("Boxed", [], {"ServiceType": "Application", "_SandboxProfile": "boxed"}),
                               ("System", [], {"ServiceType": "System"})):
        x = "/System/Library/PrivateFrameworks/Kit.framework/Versions/A/XPCServices/%s.xpc/Contents" % name
        plist(root, x + "/Info.plist", {"CFBundleIdentifier": "com.apple.kit." + name, "CFBundleExecutable": name,
                                        "XPCService": svc})
        w(root, x + "/MacOS/" + name, mb.build(
            imports=["_OBJC_CLASS_$_NSXPCListener"] + imports,
            selectors=["listener:shouldAcceptNewConnection:", "extractArchiveAtPath:withReply:"],
            identifier="com.apple.kit." + name, platform=0x0e, cs_flags=RUNTIME, cms_cns=APPLE_CHAIN))

    # 13) third-party root daemon running from an app the user dragged into /Applications
    vpn = "/Applications/Tunnel.app/Contents"
    plist(root, vpn + "/Info.plist", {"CFBundleIdentifier": "com.tunnel.app", "CFBundleExecutable": "Tunnel"})
    w(root, vpn + "/MacOS/tunneld", mb.build(identifier="com.tunnel.daemon", team="TUNL123456", cs_flags=RUNTIME,
                                            cms_cns=DEVID("Tunnel", "TUNL123456")))
    plist(root, "/Library/LaunchDaemons/com.tunnel.daemon.plist",
          {"Label": "com.tunnel.daemon", "Program": "/Applications/Tunnel.app/Contents/MacOS/tunneld",
           "RunAtLoad": True})

    # 14) root shell script that runs from a shared folder and a helper anyone can change
    w(root, "/Library/Scripts/nightly.sh", b"#!/bin/sh\n# /tmp/comment.sh\n/tmp/job.sh\n"
      b"'/Library/Application Support/Vendor/update.sh'\n/Library/Vendor/run.sh\n")
    w(root, "/Library/Vendor/run.sh", b"#!/bin/sh\n", 0o777)
    plist(root, "/Library/LaunchDaemons/com.vendor.nightly.plist",
          {"Label": "com.vendor.nightly", "ProgramArguments": ["/bin/sh", "/Library/Scripts/nightly.sh"],
           "StartInterval": 3600})

    # 10) user agent + TCC databases
    home = mkdir(root, "/Users/alice", 0o755, ATTACKER_UID, 20)
    plist(root, "/Users/alice/Library/LaunchAgents/com.alice.agent.plist",
          {"Label": "com.alice.agent", "Program": "/Applications/Notes2.app/Contents/MacOS/Notes2"}, 0o644,
          ATTACKER_UID)
    tcc = os.path.join(home, "Library/Application Support/com.apple.TCC/TCC.db")
    os.makedirs(os.path.dirname(tcc), exist_ok=True)
    con = sqlite3.connect(tcc)
    con.execute("CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER, "
                "auth_reason INTEGER, auth_version INTEGER, csreq BLOB, indirect_object_identifier TEXT)")
    con.executemany("INSERT INTO access VALUES (?,?,?,?,4,1,NULL,'UNUSED')", [
        ("kTCCServiceCamera", "com.chat.app", 0, 2),
        ("kTCCServiceScreenCapture", "com.chat.app", 0, 2),
        ("kTCCServiceSystemPolicyAllFiles", "com.notes2.app", 0, 2),
        ("kTCCServiceMicrophone", "com.denied.app", 0, 0),
    ])
    con.commit()
    con.close()
    return root
