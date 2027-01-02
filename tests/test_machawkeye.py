"""End-to-end tests on synthetic Mach-O files and a fake macOS filesystem.

Run:  python3 -m unittest discover -s tests -v
"""
import bz2
import io
import json
import os
import plistlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import types
import threading
import unittest
from unittest import mock
import urllib.request
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import fakesys  # noqa: E402
import machobuilder as mb  # noqa: E402
from machawkeye import (bounty, cli, codescan, correlate, db, diff, exposure, flags, fstrace, gkbench, knowledge,  # noqa: E402
                        macho, patterns, pkgscan, precedents,
                        queries, reach, report, rules, surface, system, verify, views)
from machawkeye.scanner import ScanOptions, scan  # noqa: E402
from machawkeye.server import make_server  # noqa: E402


class MachOParserTest(unittest.TestCase):
    def test_full_signature_roundtrip(self):
        b = mb.build(dylibs=[("@rpath/Foo.dylib", "load"), ("/usr/lib/libz.dylib", "weak")],
                     rpaths=["@executable_path/../Frameworks"],
                     imports=["_xpc_connection_get_pid", "_system"], cstrings=["/tmp/x.log", "nothing"],
                     selectors=["doThing:withReply:", "processIdentifier"],
                     info_plist={"SMAuthorizedClients": ["identifier com.x"]}, team="TEAM123456",
                     cs_flags=0x10000, entitlements={"com.apple.private.tcc.allow": ["kTCCServiceCamera"]},
                     cms_cns=["Apple Root CA", "Developer ID Application: X (TEAM123456)"],
                     launch_constraints=True, restrict=True, dyld_env=["DYLD_FRAMEWORK_PATH=/tmp"])
        m = macho.parse_bytes(mb.fat(b, b))
        self.assertTrue(m.is_fat)
        self.assertEqual(len(m.slices), 2)
        s = m.preferred
        self.assertEqual(s.arch, "arm64")
        self.assertEqual(s.filetype, macho.MH_EXECUTE)
        self.assertEqual([(d.name, d.kind) for d in s.dylibs],
                         [("@rpath/Foo.dylib", "load"), ("/usr/lib/libz.dylib", "weak")])
        self.assertEqual(s.rpaths, ["@executable_path/../Frameworks"])
        self.assertIn("_xpc_connection_get_pid", s.imports)
        self.assertEqual(s.interesting_strings, ["/tmp/x.log"])
        self.assertEqual(s.xpc_selectors, ["doThing:withReply:"])
        self.assertEqual(s.objc_markers, ["processIdentifier"])
        self.assertEqual(s.info_plist["SMAuthorizedClients"], ["identifier com.x"])
        self.assertTrue(s.has_restrict_segment)
        self.assertEqual(s.dyld_environment, ["DYLD_FRAMEWORK_PATH=/tmp"])
        sig = s.signature
        cd = sig.primary
        self.assertEqual(cd.identifier, "com.test.bin")
        self.assertEqual(cd.team_id, "TEAM123456")
        self.assertIn("runtime", cd.flag_names)
        self.assertEqual(len(cd.cdhash), 40)
        self.assertEqual(sig.entitlements, {"com.apple.private.tcc.allow": ["kTCCServiceCamera"]})
        self.assertEqual(sig.launch_constraints, {"self": {"ccat": 1}})
        self.assertFalse(sig.is_adhoc)
        self.assertIn("Developer ID Application: X (TEAM123456)", sig.certificates)

    def test_sniff_and_garbage(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "bin")
            with open(p, "wb") as fh:
                fh.write(mb.build())
            self.assertEqual(macho.sniff(p), macho.MH_EXECUTE)
            q = os.path.join(d, "java.class")
            with open(q, "wb") as fh:
                fh.write(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 64)  # Java class, not fat
            self.assertIsNone(macho.sniff(q))
            with self.assertRaises(macho.MachOError):
                macho.parse(q)
            # truncated / corrupt files must not raise anything but MachOError
            t = os.path.join(d, "trunc")
            with open(t, "wb") as fh:
                fh.write(mb.build()[:200])
            try:
                macho.parse(t)
            except macho.MachOError:
                pass
        finally:
            shutil.rmtree(d)

    def test_der_entitlements(self):
        inner = b"\x30\x0b\x0c\x06key.ab\x01\x01\xff"
        dct = b"\xb0" + bytes([len(inner)]) + inner
        der = b"\x70" + bytes([3 + len(dct)]) + b"\x02\x01\x01" + dct
        self.assertEqual(macho.der_decode(der), {"key.ab": True})

    def test_real_samples_if_present(self):
        # Optional: real Developer ID signed binaries downloaded by CI/dev (not shipped in the repo)
        p = os.environ.get("MHE_REAL_SAMPLE")
        if not p or not os.path.exists(p):
            self.skipTest("set MHE_REAL_SAMPLE to a real Mach-O to run")
        m = macho.parse(p)
        self.assertTrue(m.slices)


class EndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mhe_test_")
        cls.root = os.path.join(cls.tmp, "fs")
        os.makedirs(cls.root)
        fakesys.build(cls.root)
        cls.db = os.path.join(cls.tmp, "scan.db")
        cls.meta = scan(ScanOptions(roots=["/"], sysroot=cls.root, output=cls.db, as_uid=fakesys.ATTACKER_UID,
                                    jobs=1, quiet=True))
        cls.con = db.connect(cls.db)
        rows = cls.con.execute("SELECT rule, path FROM findings").fetchall()
        cls.found = {(r[0], r[1].replace(cls.root, "")) for r in rows}

    @classmethod
    def tearDownClass(cls):
        cls.con.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def assertFinding(self, rule, path):
        self.assertIn((rule, path), self.found, "missing %s on %s; have %s" % (rule, path, sorted(self.found)))

    def test_expected_findings(self):
        self.assertFinding("INJ-DYLIB-HIJACK", "/usr/libexec/tccdeputyd")
        self.assertFinding("INJ-TASK-PORT", "/usr/bin/legacytool")
        self.assertFinding("SIP-HERITABLE-SPAWN", "/usr/bin/sipper")
        self.assertFinding("XPC-CLIENT-CHECK", "/Library/PrivilegedHelperTools/com.vendor.helper")
        self.assertFinding("FS-LAUNCHD-WRITABLE", "/Library/PrivilegedHelperTools/com.vendor.helper")
        self.assertFinding("FS-TMP-RACE", "/Library/PrivilegedHelperTools/com.vendor.helper")
        self.assertFinding("FS-LAUNCHD-WRITABLE", "/Library/LaunchDaemons/com.vendor.updater.plist")
        kit = "/System/Library/PrivateFrameworks/Kit.framework/Versions/A/XPCServices/%s.xpc/Contents/MacOS/%s"
        self.assertFinding("XPC-SANDBOX-REACH", kit % ("Open", "Open"))
        for n in ("Checked", "Boxed", "System"):
            self.assertNotIn(("XPC-SANDBOX-REACH", kit % (n, n)), self.found)
        self.assertFinding("FS-DAEMON-IN-APP", "/Applications/Tunnel.app/Contents/MacOS/tunneld")
        self.assertFinding("SCRIPT-ROOT-UNSAFE", "/Library/Scripts/nightly.sh")
        ev = json.loads(self.con.execute("SELECT evidence FROM findings WHERE rule='SCRIPT-ROOT-UNSAFE' AND path LIKE "
                                         "'%nightly.sh'").fetchone()[0])
        self.assertEqual({(i["kind"], i["line"]) for i in ev["issues"]}, {("tmp-path", 3), ("writable-path", 4), ("writable-path", 5)})
        self.assertFinding("INJ-ELECTRON", "/Applications/Chat.app/Contents/MacOS/Chat")
        self.assertFinding("INJ-DYLD-INSERT", "/Applications/Notes2.app/Contents/MacOS/Notes2")
        if os.geteuid() == 0:  # creating a root-owned setuid file needs root
            self.assertFinding("SUID-NONAPPLE", "/usr/local/bin/suidtool")
        self.assertFinding("SANDBOX-EXCEPTIONS", "/Applications/Box.app/Contents/MacOS/Box")

    def test_no_false_positives_on_hardened(self):
        # legacytool has launch constraints: no relocation / no-LC finding
        self.assertNotIn(("PLATFORM-NO-LAUNCH-CONSTRAINTS", "/usr/bin/legacytool"), self.found)
        # absolute rpaths are not "relative" imports
        self.assertNotIn(("INJ-RELOCATE-HIJACK", "/usr/libexec/tccdeputyd"), self.found)
        # Chat has hardened runtime: no DYLD_INSERT finding
        self.assertNotIn(("INJ-DYLD-INSERT", "/Applications/Chat.app/Contents/MacOS/Chat"), self.found)

    def test_severities_and_context(self):
        sev = dict(self.con.execute("SELECT rule || path, severity FROM findings").fetchall())
        self.assertEqual(sev["XPC-CLIENT-CHECK" + self.root + "/Library/PrivilegedHelperTools/com.vendor.helper"],
                         "critical")
        b = views.binary(self.con, "Notes2")
        self.assertIn("kTCCServiceSystemPolicyAllFiles", b["tcc_services"])
        b = views.binary(self.con, "tccdeputyd")
        self.assertTrue(b["run_as_root"])
        self.assertEqual(b["mach_services"], "com.apple.tccdeputyd.xpc")
        self.assertTrue(b["is_apple"])
        chat = views.binary(self.con, "Chat.app")
        self.assertEqual(chat["bundle_info"]["electron_fuses"]["RunAsNode"], "enabled")
        self.assertEqual(chat["bundle_info"]["url_schemes"], ["chat"])

    def test_all_saved_queries_run(self):
        for q in queries.QUERIES:
            with self.subTest(q=q["id"]):
                db.query(self.con, q["sql"])
        legacy = db.query(self.con, "SELECT path FROM executables WHERE privileged='High' AND injectable='High'")
        self.assertTrue(legacy["rows"])

    def test_reports(self):
        for fmt in ("md", "html", "json", "sarif"):
            out = report.render(self.con, fmt)
            self.assertTrue(len(out) > 100, fmt)
        sarif = json.loads(report.render(self.con, "sarif"))
        self.assertTrue(sarif["runs"][0]["results"])
        fid = self.con.execute("SELECT id FROM findings WHERE rule='XPC-CLIENT-CHECK'").fetchone()[0]
        draft = report.bounty_draft(self.con, fid)
        self.assertIn("Steps to reproduce", draft)
        jid = self.con.execute("SELECT id FROM findings WHERE binary_id IS NULL").fetchone()[0]
        self.assertIn("Writable launchd job", report.bounty_draft(self.con, jid))

    def test_cli_commands(self):
        for argv in (["overview", "-d", self.db], ["findings", "-d", self.db, "-v"], ["show", "-d", self.db, "helper"],
                     ["ent", "-d", self.db, "*tcc*"], ["mach", "-d", self.db, "vendor"],
                     ["query", "-d", self.db, "top-findings"], ["queries"], ["rules"]):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(argv), 0, argv)
            self.assertTrue(buf.getvalue(), argv)

    def test_shell(self):
        from machawkeye.shell import Shell
        sh = Shell(self.db)
        buf = io.StringIO()
        with redirect_stdout(buf):
            for line in ("overview", "findings high", "top 5", "use tccdeputyd", "dylibs", "ents", "back",
                         "ents *rootless*", "q helpers", "filter root", "search Chat", "mach tcc",
                         "SELECT COUNT(*) FROM binaries", "triage 1 investigating looks real"):
                sh.onecmd(line)
        out = buf.getvalue()
        self.assertIn("Plugin.dylib", out)
        self.assertNotIn("error:", out)
        self.assertEqual(self.con.execute("SELECT status FROM findings WHERE id=1").fetchone()[0], "investigating")

    def test_surface(self):
        s = exposure.build(self.con)
        self.assertEqual(s["notes"], ["not a scan of a running Mac: only the ports that launchd opens are known"])
        web = {r["name"]: r for r in s["browser"]["items"]}
        self.assertEqual(set(web), {"com.apple.web1", "com.apple.system_installd"})
        self.assertEqual({w: h["denied"] for w, h in web["com.apple.web1"]["from"].items()},
                         {"web page process": False, "GPU process": True})
        inst = web["com.apple.system_installd"]
        self.assertEqual((inst["program"], inst["root"]), ("/usr/libexec/system_installd", True))
        self.assertIn("macro service", inst["from"]["GPU process"]["cond"])
        drv = {r["class"]: r for r in s["kernel"]["items"]}
        self.assertEqual(set(drv), {"OldDriver", "OldUserClient"})
        self.assertEqual(drv["OldUserClient"]["drivers"], ["/System/Library/Extensions/Fake.kext"])
        self.assertTrue(drv["OldUserClient"]["from"]["GPU process"]["cond"].startswith("only together with"))
        self.assertEqual((s["kernel"]["classes"], s["kernel"]["opened"]), (1, 1))
        net = {(os.path.basename(r["program"]), r["way"]): r for r in s["network"]["items"]}
        self.assertEqual(s["network"]["items"][0]["program"], "/usr/libexec/messagesd")
        self.assertIn("phone number", net["messagesd", "no click"]["text"])
        self.assertEqual(net["Preview", "no click"]["types"], ["com.x.doc"])
        self.assertTrue(net["Preview", "no click"]["sandbox"])
        self.assertEqual(net["Viewer", "one click"]["schemes"], ["view"])
        self.assertEqual((net["tccdeputyd", "open port"]["root"], net["tccdeputyd", "open port"]["known"]), (True, True))
        self.assertFalse(net["Chat", "one click"]["apple"])
        # what macOS said about the running programs, and ports seen open, win over the files
        copy = os.path.join(self.tmp, "surface_copy.db")
        shutil.copy(self.db, copy)
        c = db.connect(copy)
        path = c.execute("SELECT path FROM binaries WHERE path LIKE '%/messagesd'").fetchone()[0]
        db.set_meta(c, "live", True)
        db.set_meta(c, "sandboxed", {path: True})
        c.execute("INSERT INTO listeners VALUES ('launchd', '/usr/libexec/tccdeputyd', 'tcp', 'ssh', 'network')")
        c.execute("INSERT INTO listeners VALUES ('seen open', '/sbin/launchd', 'tcp', '22', 'network')")
        c.commit()
        net = exposure.build(c)["network"]["items"]
        self.assertEqual([r["sandbox"] for r in net if r["program"].endswith("messagesd")], ["runs in a sandbox"])
        self.assertEqual({(r["program"], tuple(r["ports"]), r["seen"]) for r in net if r["way"] == "open port"},
                         {("/usr/libexec/tccdeputyd", ("tcp 22",), True), ("/usr/libexec/tccdeputyd", ("tcp 631",), False)})
        progs = exposure.Programs(c, {}, ["/p/messagesd.sb"])
        self.assertTrue(progs.sandboxed("/usr/libexec/messagesd", {}))
        progs.live = {"/real/x": False}
        self.assertIs(progs.sandboxed("/link/x", {"realpath": "/real/x"}), False)
        self.assertIsNone(progs.sandboxed("/usr/libexec/other", {"identifier": "com.x"}))
        c.close()
        for argv, yes, no in ((["surface"], "Kernel: driver classes", "error"),
                              (["surface", "network", "--all"], "messagesd", "Kernel: driver")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(argv + ["-d", self.db]), 0)
            self.assertIn(yes, buf.getvalue())
            self.assertNotIn(no, buf.getvalue())
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli.main(["surface", "kernel", "--json", "-d", self.db])
        self.assertEqual(set(json.loads(buf.getvalue())), {"notes", "kernel"})

    def test_diff(self):
        root2 = os.path.join(self.tmp, "fs2")
        os.makedirs(root2)
        fakesys.build(root2, variant=2)
        db2 = os.path.join(self.tmp, "scan2.db")
        scan(ScanOptions(roots=["/"], sysroot=root2, output=db2, as_uid=fakesys.ATTACKER_UID, jobs=1, quiet=True))
        tmpdb = os.path.join(self.tmp, "scan1_copy.db")
        shutil.copy(self.db, tmpdb)
        c = db.connect(tmpdb)
        c.execute("UPDATE binaries SET run_as_root=1, is_running=1 WHERE path LIKE '%/Box'")
        c.commit()
        c.close()
        d = diff.diff(tmpdb, db2)
        changed = [x for x in d["entitlement_changes"] if x["path"].endswith("Box")]
        self.assertTrue(changed and "com.apple.private.tcc.manager" in changed[0]["added"])
        self.assertEqual(changed[0]["weight"], 95)
        self.assertEqual([(os.path.basename(x["path"]), x["root_in"]) for x in d["running_changes"]], [("Box", "old")])
        self.assertFalse(d["added_binaries"] or d["removed_binaries"], "the two copies sit in different folders")
        cats = {x["id"]: x["items"] for x in d["categories"]}

        def text(cat, kind):
            return "\n".join(x["text"] for x in cats[cat] if x["kind"] == kind)
        self.assertIn("application.sb: now has allow mach-lookup com.apple.tccdeputyd.xpc (root, /usr/libexec/tccdeputyd)",
                      text("sandbox", "profile"))
        self.assertRegex(text("sandbox", "profile"), r"common.sb: no longer has allow file-write\* .*possible silent fix")
        self.assertIn("com.apple.web2", text("browser", "profile"))
        self.assertNotIn("com.apple.web1", text("browser", "profile"))
        self.assertIn("NewUserClient", text("kernel", "profile"))
        self.assertIn("new user client class NewUserClient in /System/Library/Extensions/Fake.kext (sandboxed apps may",
                      text("kernel", "driver"))
        self.assertNotIn("OldDriver", text("kernel", "driver"))
        self.assertIn("/usr/libexec/tccdeputyd waits on tcp port 5900, network", text("network", "listener"))
        self.assertNotIn("631", text("network", "listener"))
        self.assertIn("view-remote", text("network", "url scheme"))
        self.assertTrue(any(x["entitlement"] == "com.apple.private.tcc.manager" for x in cats["third_party"]
                            if x["kind"] == "entitlement"))
        self.assertFalse(d["notes"])
        self.assertFalse([x for c in diff.diff(db2, db2)["categories"] for x in c["items"]])
        for argv, yes, no in ((["diff", tmpdb, db2], "Everything that changed", "--category sandbox"),
                              (["diff", tmpdb, db2, "--category", "kernel"], "NewUserClient", "Everything")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(argv), 0)
            self.assertIn(yes, buf.getvalue())
            self.assertNotIn(no, buf.getvalue())
        # a scan of an older version: say so, and do not call everything new
        c = db.connect(tmpdb)
        c.execute("DELETE FROM scan_meta WHERE key='surface'")
        for t in ("sandbox_rules", "drivers", "listeners"):
            c.execute("DROP TABLE " + t)
        db.set_meta(c, "roots", ["/usr"])
        c.commit()
        c.close()
        c = db.connect(db2)
        db.set_meta(c, "os", {"version": "26.2", "build": "25X2a"})
        c.commit()
        c.close()
        d = diff.diff(tmpdb, db2)
        self.assertFalse([x for c in d["categories"] for x in c["items"] if x["kind"] in ("profile", "driver", "listener")])
        self.assertEqual([n[:28] for n in d["notes"]], ["the two scans did not cover ", "the older scan was made by a",
                                                        "the newer scan is a beta: Ap"])


class SurfaceTest(unittest.TestCase):
    def rules(self, text):
        return surface.profile_rules(surface.parse_sexp(text))

    def test_profile_rules(self):
        self.assertEqual(self.rules('(allow mach-lookup file-read* (literal "/a" "/b") (with no-log))'),
                         {("allow", op, '(literal "/%s")' % x, "") for op in ("mach-lookup", "file-read*") for x in "ab"})
        self.assertEqual(self.rules('(deny default) #| (allow x) |# (allow process-exec* (with no-sandbox))'),
                         {("deny", "default", "", ""), ("allow", "process-exec*", "", "(with no-sandbox)")})
        self.assertEqual(self.rules('(if (param "X") (allow a) (begin (allow b)))(unless t (allow c))'),
                         {("allow", "a", "", '(param "X")'), ("allow", "b", "", '(not (param "X"))'),
                          ("allow", "c", "", "(not t)")})
        self.assertEqual(self.rules('(define (r p) (allow file-read* (subpath p)))(r "/usr")(import "x.sb")'),
                         {("allow", "file-read*", "(subpath p)", "in macro r"), ("call", "r", '"/usr"', ""),
                          ("import", "", "x.sb", "")})
        # brackets, quotes and semicolons inside strings are text
        self.assertEqual(self.rules('(allow file-read* (regex #"^/a;(b|c)\\"$"))'),
                         {("allow", "file-read*", '(regex #"^/a;(b|c)\\"$")', "")})
        got = self.rules('(allow mach-lookup (global-name "s") (apply-message-filter (deny mach-message-send)))')
        self.assertIn(("allow", "mach-lookup", '(global-name "s")', ""), got)
        self.assertIn(("deny", "mach-message-send", "", 'messages to (global-name "s")'), got)
        self.assertEqual(self.rules(")))((allow a"), {("allow", "a", "", "")})

    def test_closure(self):
        imports = {"/p/application.sb": {"common.sb"}, "/p/common.sb": {"/p/system.sb"}, "/p/system.sb": {"common.sb"},
                   "/p/other.sb": {"system.sb"}}
        self.assertEqual(surface.closure(imports, "/p/application.sb"), set(imports) - {"/p/other.sb"})
        self.assertEqual(surface.closure(imports, None), set())

    def test_listeners(self):
        self.assertEqual(surface.job_listeners({"socket_defs": {
            "a": {"SockServiceName": "ssh"}, "b": [{"SockServiceName": 53, "SockType": "dgram"}],
            "c": {"SockPathName": "/x", "SockServiceName": "1"}, "d": {"SockServiceName": "2", "SockNodeName": "127.0.0.1"},
            "e": {"SockServiceName": "3", "SockPassive": False}}}),
            [("tcp", "2", "this Mac only"), ("tcp", "ssh", "network"), ("udp", "53", "network")])
        text = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rxbytes      txbytes  rhiwat  shiwat    process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
tcp4       0      0  *.7000                 *.*                    LISTEN             0            0  131072  131072 ControlCenter:612  00180 00000006 0000000000000a1f 00000000 00000900      1      0 000000
tcp46      0      0  *.50123                *.*                    LISTEN             0            0  131072  131072      rapportd:500  00180 00000006 0000000000000a1f 00000000 00000900      1      0 000000
tcp4       0      0  127.0.0.1.631          *.*                    LISTEN             0            0  131072  131072  My App Helper:77  00180 00000006 0000000000000a1f 00000000 00000900      1      0 000000
tcp4       0      0  10.0.0.2.52000         1.2.3.4.443            ESTABLISHED      100          100  131072  131072  My App Helper:77  00182 00000006 0000000000000a1f 00000000 00000900      1      0 000000
udp4       0      0  *.5353                 *.*                                       0            0  786896    9216 mDNSResponder:400  00100 00000000 0000000000000a1f 00000000 00000800      1      0 000000
udp4       0      0  *.*                    *.*                                       0            0  786896    9216       x:401  00100 00000000 0000000000000a1f 00000000 00000800      1      0 000000
"""
        self.assertEqual(surface.parse_netstat(text, {612: "/System/CC", 400: "/usr/sbin/mDNSResponder"}), {
            ("/System/CC", "tcp", "7000", "network"), ("rapportd", "tcp", "dynamic", "network"),
            ("My App Helper", "tcp", "631", "this Mac only"), ("/usr/sbin/mDNSResponder", "udp", "5353", "network")})


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mhe_srv_")
        root = os.path.join(cls.tmp, "fs")
        os.makedirs(root)
        fakesys.build(root)
        cls.db = os.path.join(cls.tmp, "scan.db")
        scan(ScanOptions(roots=["/"], sysroot=root, output=cls.db, as_uid=fakesys.ATTACKER_UID, jobs=1, quiet=True))
        cls.httpd, cls.app = make_server(cls.db, "127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def req(self, path, body=None, token=True, host=None):
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path),
                                   data=json.dumps(body).encode() if body is not None else None)
        if token:
            r.add_header("X-MHE-Token", self.app.token)
        if host:
            r.add_header("Host", host)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_security_controls(self):
        self.assertEqual(self.req("/api/overview", token=False)[0], 403)
        self.assertEqual(self.req("/", host="attacker.example")[0], 403)
        code, body = self.req("/api/query", {"sql": "DELETE FROM findings"})
        self.assertEqual(code, 400)
        self.assertIn(b"readonly", body)

    def test_api(self):
        code, body = self.req("/")
        self.assertEqual(code, 200)
        self.assertIn(self.app.token.encode(), body)
        for p in ("/api/overview", "/api/findings?severity=critical,high", "/api/binaries?filter=root",
                  "/api/binary?id=1", "/api/queries", "/api/rules", "/api/ent?pattern=*tcc*", "/api/mach?pattern=vendor",
                  "/api/draft?id=1", "/api/report?format=html"):
            code, _ = self.req(p)
            self.assertEqual(code, 200, p)
        code, body = self.req("/api/query", {"id": "top-findings"})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(body)["rows"])
        self.assertEqual(self.req("/api/triage", {"id": 1, "status": "confirmed"})[0], 200)
        self.assertEqual(self.req("/api/triage", {"id": 1, "status": "<script>"})[0], 400)
        code, body = self.req("/api/verify", {"id": 1})
        self.assertEqual(code, 200, body)
        v = json.loads(body)
        self.assertIn(v["verdict"], ("confirmed", "refuted", "manual"))
        self.assertTrue(v["checks"])
        for p in ("/api/sipgraph", "/api/triggers?id=1"):
            code, body = self.req(p)
            self.assertEqual(code, 200, p + str(body))
        code, body = self.req("/api/verification?id=1")
        self.assertEqual(json.loads(body)["finding_id"], 1)
        self.assertEqual(self.req("/api/verify", {"id": 999999})[0], 404)


class DiscoveryTest(unittest.TestCase):
    def test_prunes_noise_dirs(self):
        from machawkeye.scanner import discover
        root = tempfile.mkdtemp()
        try:
            exe = mb.build(filetype=2)
            for rel in ("keep/tool", "node_modules/x/tool", ".venv/bin/tool",
                        "Users/u/Library/CloudStorage/OneDrive/tool"):
                fp = os.path.join(root, rel)
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                with open(fp, "wb") as fh:
                    fh.write(exe)
                os.chmod(fp, 0o755)
            stats = {}
            found = [p for kind, p, _ in discover([root], [os.path.join(root, "Users/u/Library/CloudStorage")],
                                                  {2}, stats=stats) if kind == "macho"]
            self.assertEqual(found, [os.path.join(root, "keep/tool")])
            self.assertGreaterEqual(stats.get("pruned", 0), 3)
        finally:
            shutil.rmtree(root)


class VerifyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mhe_ver_")
        cls.root = os.path.join(cls.tmp, "fs")
        os.makedirs(cls.root)
        fakesys.build(cls.root)
        cls.db = os.path.join(cls.tmp, "scan.db")
        scan(ScanOptions(roots=["/"], sysroot=cls.root, output=cls.db, as_uid=fakesys.ATTACKER_UID, jobs=1, quiet=True))
        cls.con = db.connect(cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.con.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _one(self, rule, path_part=""):
        rows = [f for f in verify.resolve_finding(self.con, rule) if path_part in f["path"]]
        self.assertTrue(rows, "no %s finding" % rule)
        return rows[0]

    def test_task_port_platform_binary_needs_probe(self):
        f = self._one("INJ-TASK-PORT", "legacytool")
        v = verify.verify_finding(self.con, f)
        st = {c.id: c.status for c in v.checks}
        self.assertEqual(st["gta"], verify.CONFIRMED)
        self.assertEqual(st["impact"], verify.CONFIRMED)
        self.assertEqual(st["platform"], verify.WARN)
        self.assertEqual(st["probe"], verify.MANUAL)
        self.assertEqual(v.verdict, verify.MANUAL)
        self.assertEqual(v.severity_after, rules.SEVERITY_ORDER[rules.SEVERITY_ORDER.index(v.severity_before) + 1])

    def test_sip_heritable_checks(self):
        f = self._one("SIP-HERITABLE-SPAWN", "sipper")
        v = verify.verify_finding(self.con, f)
        st = {c.id: c for c in v.checks}
        self.assertEqual(st["spawn"].status, verify.CONFIRMED)
        self.assertEqual(st["interpreters"].status, verify.CONFIRMED)
        self.assertIn("PERL5OPT", st["interpreters"].detail)
        self.assertEqual(st["paths"].status, verify.CONFIRMED)  # /tmp/sipper.pl can be squatted
        self.assertEqual(st["trace"].status, verify.MANUAL)

    def test_live_permission_rule_confirms_and_saves(self):
        f = self._one("INJ-DYLIB-HIJACK", "tccdeputyd")
        v = verify.verify_finding(self.con, f)
        self.assertEqual(v.verdict, verify.CONFIRMED)
        verify.save(self.con, v, {})
        self.assertEqual(verify.latest(self.con, f["id"])["verdict"], verify.CONFIRMED)
        self.assertIn("## Verification", report.bounty_draft(self.con, f["id"]))
        self.assertEqual([x for x in views.findings(self.con) if x["id"] == f["id"]][0]["verdict"], "confirmed")

    def test_removed_binary_is_refuted_and_severity_drops(self):
        f = self._one("SIP-HERITABLE-SPAWN", "sipper")
        src = f["path"]
        os.rename(src, src + ".bak")
        try:
            v = verify.verify_finding(self.con, f)
        finally:
            os.rename(src + ".bak", src)
        self.assertEqual(v.verdict, verify.REFUTED)
        self.assertEqual(v.severity_after, "info")

    def test_parse_eslogger_children(self):
        tgt = "/usr/libexec/target"
        lines = [
            json.dumps({"process": {"executable": {"path": "/usr/libexec/launchd"}, "audit_token": {"pid": 1}},
                        "event": {"exec": {"target": {"executable": {"path": tgt}, "audit_token": {"pid": 50}},
                                           "args": [tgt]}}}),
            json.dumps({"process": {"executable": {"path": tgt}, "audit_token": {"pid": 50}},
                        "event": {"fork": {"child": {"audit_token": {"pid": 51}}}}}),
            json.dumps({"process": {"executable": {"path": tgt}, "audit_token": {"pid": 51}, "ppid": 50},
                        "event": {"exec": {"target": {"executable": {"path": "/bin/zsh"}, "audit_token": {"pid": 51}},
                                           "args": ["/bin/zsh", "/tmp/x.sh"]}}}),
            json.dumps({"process": {"executable": {"path": "/bin/ls"}, "audit_token": {"pid": 9}},
                        "event": {"exec": {"target": {"executable": {"path": "/bin/ls"}}, "args": ["ls"]}}}),
            "not json",
        ]
        res = verify.parse_eslogger(lines, tgt)
        self.assertEqual([c["path"] for c in res["children"]], ["/bin/zsh"])
        self.assertIn(50, res["target_pids"])

    def test_cli_verify_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["verify", "-d", self.db, "INJ-TASK-PORT", "--all", "--json", "--no-save"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out and out[0]["rule"] == "INJ-TASK-PORT")


class FsTraceTest(unittest.TestCase):
    TGT = "/System/Library/PrivateFrameworks/X.framework/XPCServices/S.xpc/Contents/MacOS/S"

    @staticmethod
    def ev(exe, pid, kind, body, euid=0, ppid=1):
        return json.dumps({"process": {"executable": {"path": exe}, "ppid": ppid,
                                       "audit_token": {"pid": pid, "euid": euid, "ruid": euid}},
                           "event": {kind: body}})

    def lines(self):
        T, ev = self.TGT, self.ev
        return [
            ev("/sbin/launchd", 1, "exec", {"target": {"executable": {"path": T}, "audit_token": {"pid": 70}}, "args": [T]}),
            ev(T, 70, "open", {"file": {"path": "/tmp/.reserved"}, "fflag": 0x2 | 0x200}),            # write+creat
            ev(T, 70, "open", {"file": {"path": "/tmp/safe"}, "fflag": 0x2 | 0x200 | 0x100}),         # +NOFOLLOW
            ev(T, 70, "create", {"destination_type": 1,
                                 "destination": {"new_path": {"dir": {"path": "/private/var/tmp"}, "filename": "m.log"}}}),
            ev(T, 70, "rename", {"source": {"path": "/tmp/UpdateMetrics/Events/e1"}, "destination_type": 0,
                                 "destination": {"existing_file": {"path": "/private/var/db/x"}}}),
            ev(T, 70, "mmap", {"source": {"path": "/Users/Shared/plugin.dylib"}}),
            ev(T, 70, "open", {"file": {"path": "/System/Library/foo"}, "fflag": 0x1}),
            ev(T, 70, "fork", {"child": {"audit_token": {"pid": 71}}}),
            ev(T, 71, "exec", {"target": {"executable": {"path": "/bin/zsh"}, "audit_token": {"pid": 71}},
                               "args": ["/bin/zsh", "-c", "true"]}, ppid=70),
            ev("/bin/zsh", 71, "open", {"file": {"path": "/tmp/child.txt"}, "fflag": 0x2}),
            ev("/usr/bin/other", 99, "open", {"file": {"path": "/tmp/unrelated"}, "fflag": 0x2}),
            "garbage",
        ]

    def test_parse_follows_tree(self):
        res = fstrace.parse(self.lines(), self.TGT)
        paths = {(r["op"], r["path"]) for r in res["fs"]}
        self.assertIn(("open", "/tmp/.reserved"), paths)
        self.assertIn(("create", "/private/var/tmp/m.log"), paths)
        self.assertIn(("open", "/tmp/child.txt"), paths)          # child of the target
        self.assertNotIn(("open", "/tmp/unrelated"), paths)       # other process
        self.assertEqual([c["path"] for c in res["children"]], ["/bin/zsh"])
        self.assertEqual(sorted(res["target_pids"]), [70, 71])
        op = [r for r in res["fs"] if r.get("path") == "/tmp/safe"][0]
        self.assertEqual(op["flags"], ["WRITE", "NOFOLLOW", "CREAT"])

    def test_assess(self):
        who = system.Principal(501, {20}, "attacker")
        flagged = {r["path"]: r for r in fstrace.assess(fstrace.parse(self.lines(), self.TGT), who, True)}
        self.assertEqual(flagged["/Users/Shared/plugin.dylib"]["severity"], "critical")
        self.assertEqual(flagged["/tmp/.reserved"]["severity"], "high")
        self.assertEqual(flagged["/tmp/safe"]["severity"], "low")
        self.assertEqual(flagged["/private/var/db/x"]["severity"], "high")   # rename from attacker-controlled source
        self.assertNotIn("/System/Library/foo", flagged)
        unpriv = fstrace.parse([self.ev(self.TGT, 5, "open", {"file": {"path": "/tmp/a"}, "fflag": 2}, euid=501)],
                               self.TGT, {5})
        self.assertEqual(fstrace.assess(unpriv, who, False), [])

    def test_world_writable_file_in_root_dir_is_tamper_not_symlink_race(self):
        # a world-writable file/device in a root-owned dir (/dev/dtracehelper) is content-writable
        # but cannot be symlink-swapped, so it must not be flagged as a high "symlink target"
        who = system.Principal(501, {20}, "attacker")
        act = {"fs": [{"op": "open", "path": "/dev/dtracehelper", "flags": ["WRITE"], "euid": 0}],
               "children": [], "parents": []}
        ow, orr = fstrace.attacker_writable, fstrace.attacker_can_replace
        fstrace.attacker_writable = lambda p, w: "file writable"
        fstrace.attacker_can_replace = lambda p, w: ""
        try:
            hit = {r["path"]: r for r in fstrace.assess(act, who, True)}["/dev/dtracehelper"]
            self.assertEqual(hit["severity"], "low")
            self.assertIn("tamper", hit["issue"])
            # but when the directory entry can be swapped, it is a real high symlink target
            fstrace.attacker_can_replace = lambda p, w: "parent dir writable"
            hit2 = {r["path"]: r for r in fstrace.assess(act, who, True)}["/dev/dtracehelper"]
            self.assertEqual(hit2["severity"], "high")
            self.assertIn("symlink target", hit2["issue"])
        finally:
            fstrace.attacker_writable, fstrace.attacker_can_replace = ow, orr

    def test_probe_tmp_plant_detect_cleanup(self):
        if not os.path.isdir("/tmp") or not os.access("/tmp", os.W_OK):
            self.skipTest("/tmp not writable")
        base = "/tmp/mhe-test-%d" % os.getpid()
        who = system.Principal.for_uid(os.getuid())
        targets = [base + "/sub/followed", base + "/untouched", "/tmp/a/XXXXXX", "/etc/notmp"]
        self.assertEqual(fstrace.probe_candidates(targets), targets[:2])
        state = fstrace.plant(targets, who)
        try:
            self.assertTrue(os.path.islink(targets[0]))
            with open(targets[0], "a") as fh:  # "privileged process" writes through the link
                fh.write("pwned\n")
            activity = {"fs": [{"op": "open", "path": targets[0]}]}
            res = {r["path"]: r for r in fstrace.check_and_cleanup(state, activity, who)}
        finally:
            shutil.rmtree(base, ignore_errors=True)
        self.assertTrue(res[targets[0]]["followed_symlink"])
        self.assertTrue(res[targets[0]]["wrote_through_link"])     # bytes were appended through the link
        self.assertFalse(res[targets[0]]["read_only"])
        self.assertFalse(res[targets[1]]["process_touched_path"])
        self.assertFalse(os.path.lexists(targets[0]) or os.path.lexists(base + "/sub"))
        self.assertFalse(os.path.exists(state["canary_dir"]))

    def _assess_read(self, path, *flags, base="/"):
        who = system.Principal(54321, {54321}, "attacker", base)
        act = {"fs": [{"op": "open", "path": path, "flags": ["READ"] + list(flags), "euid": 0}],
               "children": [], "parents": []}
        with mock.patch.object(fstrace, "WORLD_WRITABLE", ()):   # the fixture itself lives in /tmp
            return fstrace.assess(act, who, True)

    def test_read_severity_follows_who_controls_the_content(self):
        base = tempfile.mkdtemp()
        try:
            os.chmod(base, 0o755)
            conf = os.path.join(base, "svc.conf")
            open(conf, "w").close()
            os.chmod(conf, 0o644)
            self.assertEqual(self._assess_read(conf, base=base), [])                       # not writable: no lead
            os.chmod(conf, 0o666)
            hit = self._assess_read(conf, base=base)[0]                                    # existing but editable
            self.assertEqual((hit["severity"], "modify" in hit["issue"]), ("medium", True))
            self.assertEqual(self._assess_read(conf, "NOFOLLOW_ANY", base=base)[0]["severity"], "low")
            os.chmod(base, 0o777)
            hit = self._assess_read(os.path.join(base, "missing.conf"), base=base)[0]
            self.assertEqual((hit["severity"], "pre-create" in hit["issue"]), ("medium", True))
        finally:
            shutil.rmtree(base, ignore_errors=True)
        self.assertEqual(self._assess_read("/dev/null")[0]["severity"], "low")  # device node

    def test_sip_protected_path_is_not_attacker_writable(self):
        # Preboot Cryptexes: a read whose parent stat looks writable but SIP blocks every write.
        who = system.Principal(54321, {54321}, "attacker")
        self.assertEqual(fstrace.attacker_writable("/System/Volumes/Preboot/Cryptexes/OS", who), "")
        self.assertEqual(fstrace.attacker_can_replace("/System/Volumes/Preboot/Cryptexes/OS", who), "")
        act = {"fs": [{"op": "open", "path": "/System/Volumes/Preboot/Cryptexes/OS", "flags": ["READ"], "euid": 0}]}
        orig = system.can_write_file
        system.can_write_file = lambda p, w: (True, "parent dir writable")   # even if the check is fooled
        try:
            self.assertEqual(fstrace.assess(act, who, True), [])
        finally:
            system.can_write_file = orig

    def test_writable_var_db_path_is_still_reported(self):
        # /private/var/db is only partly under SIP: a prefix match must not hide a writable path there
        who = system.Principal(54321, {54321}, "attacker")
        p = "/private/var/db/mhe-test-vendor/state.conf"
        with mock.patch.object(system, "can_create", lambda path, w: (True, "writable ancestor")):
            self.assertEqual(fstrace.attacker_writable(p, who), "writable ancestor")
            restricted = types.SimpleNamespace(st_flags=fstrace.SF_RESTRICTED)
            with mock.patch.object(fstrace.os, "lstat", lambda path: restricted):
                self.assertEqual(fstrace.attacker_writable(p, who), "")

    def test_write_and_open_agree_on_a_non_swappable_file(self):
        # a root log at 0666 in a root-owned dir: the open (append) and the write of the same file must
        # not disagree -- both are tamper-only, neither is a symlink redirect.
        base = os.path.realpath(tempfile.mkdtemp())
        who = system.Principal(54321, {54321}, "attacker", base)
        try:
            os.chmod(base, 0o755)                       # root-owned dir: entry cannot be swapped
            log = os.path.join(base, "svc.log")
            open(log, "w").close()
            os.chmod(log, 0o666)
            act = {"fs": [{"op": "open", "path": log, "flags": ["WRITE", "APPEND"], "euid": 0},
                          {"op": "write", "path": log, "euid": 0}]}
            with mock.patch.object(fstrace, "WORLD_WRITABLE", ()):   # the fixture is under /tmp; the real log is not
                flagged = fstrace.assess(act, who, True)
            sev = {r["op"]: r["severity"] for r in flagged}
            self.assertEqual((sev.get("open"), sev.get("write")), ("low", "low"))
            self.assertTrue(all("tamper only" in r["issue"] for r in flagged))
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_idle_running_target_is_not_reported_as_having_run(self):
        # a daemon already up before the trace: its pid is known, but nothing it did was seen
        idle = dict(fstrace.parse([self.ev("/usr/bin/other", 9, "open", {"file": {"path": "/x"}, "fflag": 1})],
                                  self.TGT, {318}), seed_pids=[318])
        self.assertEqual(idle["target_pids"], [318])
        self.assertFalse(fstrace.started(idle) or fstrace.ran(idle))
        self.assertIn("already running (pid 318)", fstrace.empty_reason(idle))
        self.assertIn("no events at all", fstrace.empty_reason(dict(fstrace.parse([], self.TGT), seed_pids=[])))
        live = dict(fstrace.parse(self.lines(), self.TGT), seed_pids=[])
        self.assertTrue(fstrace.started(live) and fstrace.ran(live))
        self.assertEqual(fstrace.empty_reason(live), "")

    def test_system_link_to_writable_dir_is_not_an_attacker_link(self):
        # macOS: /tmp -> private/tmp (1777). The target is writable, but the link is not the attacker's.
        base = os.path.realpath(tempfile.mkdtemp())
        who = system.Principal(54321, {54321}, "attacker", base)
        try:
            os.chmod(base, 0o755)
            shared, link = os.path.join(base, "private_tmp"), os.path.join(base, "tmp")
            os.mkdir(shared)
            os.chmod(shared, 0o1777)
            os.symlink(shared, link)
            act = {"fs": [{"op": "open", "path": link + "/x", "flags": ["WRITE", "CREAT", "NOFOLLOW"], "euid": 0}]}
            self.assertEqual(fstrace.attacker_symlinks(act, who), {})
            self.assertEqual(fstrace.assess(act, who, True)[0]["severity"], "low")
            os.chmod(base, 0o777)                                   # now the link itself can be swapped
            self.assertEqual(fstrace.attacker_symlinks(act, who), {link: shared})
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_root_job_logging_to_tmp_is_reported(self):
        base = tempfile.mkdtemp()
        try:
            plist = os.path.join(base, "com.vendor.svc.plist")
            with open(plist, "wb") as fh:
                plistlib.dump({"Label": "com.vendor.svc", "ProgramArguments": ["/opt/vendor/svc"],
                               "StandardOutPath": "/tmp/svc.out", "StandardErrorPath": "/var/log/svc.err"}, fh)
            job = system.parse_launchd_plist(plist, "daemon", system.Principal(54321, {54321}, "attacker"))
        finally:
            shutil.rmtree(base, ignore_errors=True)
        self.assertEqual(job["output_paths"], ["/tmp/svc.out", "/var/log/svc.err"])
        f = {"path": "/opt/vendor/svc", "run_as_root": True, "launchd_jobs": [job]}
        hit = list(rules.r_tmp(f))[0]
        self.assertEqual((hit.severity, hit.evidence["launchd_output"]), ("medium", ["/tmp/svc.out"]))
        self.assertEqual(list(rules.r_tmp(dict(f, launchd_jobs=[dict(job, user="tris")]))), [])

    def test_symlink_mode_bits_do_not_make_it_writable(self):
        base = tempfile.mkdtemp()
        who = system.Principal(54321, {54321}, "attacker", base)
        try:
            os.chmod(base, 0o755)
            target, link = os.path.join(base, "t"), os.path.join(base, "l")
            open(target, "w").close()
            os.chmod(target, 0o644)
            os.symlink(target, link)
            self.assertEqual(system.can_write_file(link, who), (False, ""))
            os.chmod(target, 0o666)
            self.assertTrue(system.can_write_file(link, who)[0])
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_file_inside_a_locked_folder_is_out_of_reach(self):
        # ARDAgent: root reads .../Remote Desktop/Client/publickey, and Client is drwx------ root
        base = os.path.realpath(tempfile.mkdtemp())
        who = system.Principal(54321, {54321}, "attacker", base)
        outer, locked = os.path.join(base, "outer"), os.path.join(base, "outer", "Client")
        key, missing = os.path.join(locked, "sub", "publickey"), os.path.join(locked, "sub", "new")
        try:
            os.makedirs(os.path.dirname(key))
            open(key, "w").close()
            os.chmod(key, 0o666)
            os.chmod(os.path.dirname(key), 0o777)
            os.chmod(outer, 0o755)
            read = lambda: self._assess_read(key, base=base)  # noqa: E731
            os.chmod(locked, 0o755)
            self.assertEqual((read()[0]["severity"], system.can_create(missing, who)[0]), ("medium", True))
            self.assertTrue(fstrace._plant_ok(missing, who))
            os.chmod(locked, 0o700)
            self.assertEqual(read(), [])
            self.assertEqual(system.can_write_file(key, who), (False, ""))
            self.assertEqual(system.can_create(missing, who), (False, ""))
            self.assertFalse(fstrace._plant_ok(missing, who))
            link = os.path.join(base, "link")                       # the way in is judged behind a link too
            os.symlink(locked, link)
            self.assertFalse(system.can_reach(os.path.join(link, "sub", "publickey"), who))
            os.chmod(outer, 0o777)                                  # the locked folder itself can be swapped
            self.assertEqual(read()[0]["severity"], "medium")
            os.chmod(outer, 0o1777)                                 # not when the folder above is sticky
            self.assertEqual(read(), [])
            acl = "!#acl 1\nuser:0000:attacker:54321:allow:read,search"
            with mock.patch.object(system, "get_acl", lambda p: acl if p == locked else ""):
                self.assertEqual(read()[0]["severity"], "medium")
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_observed_decoy_candidates_only_safe_paths(self):
        who = system.Principal(501, {20}, "attacker")
        act = {"fs": [{"op": "open", "path": "/tmp/UpdateMetrics/run/x"},   # replaceable, non-existing
                      {"op": "rename", "source": "/tmp/UpdateMetrics/src", "path": "/var/db/y"}]}
        orr = fstrace.attacker_can_replace
        # only the two /tmp/UpdateMetrics entries are attacker-replaceable here
        fstrace.attacker_can_replace = lambda p, w: "ok" if p.startswith("/tmp/UpdateMetrics") else ""
        try:
            got = fstrace.observed_decoy_candidates(act, who)
        finally:
            fstrace.attacker_can_replace = orr
        self.assertIn("/tmp/UpdateMetrics/run/x", got)
        self.assertIn("/tmp/UpdateMetrics/src", got)
        self.assertNotIn("/var/db/y", got)   # not attacker-replaceable

    def test_plant_never_touches_an_existing_file(self):
        who = system.Principal(501, {20}, "attacker")
        # even if handed a real existing file outside a temp dir, plant must refuse it
        state = fstrace.plant(["/etc/hosts", "/dev/null"], who)
        try:
            self.assertEqual(state["planted"], [])
        finally:
            shutil.rmtree(state["canary_dir"], ignore_errors=True)

    def test_probe_tmp_decoy_dir_written_by_root(self):
        if os.getuid() != 0:
            self.skipTest("needs root to model a root process writing into an attacker-owned dir")
        base = "/tmp/mhe-decoy-%d" % os.getpid()
        who = system.Principal(fakesys.ATTACKER_UID, {20}, "attacker")
        state = fstrace.plant([base + "/metrics/events"], who)
        try:
            self.assertEqual(os.lstat(base).st_uid, fakesys.ATTACKER_UID)
            with open(base + "/metrics/rootfile", "w") as fh:  # root trusts the attacker-owned directory
                fh.write("x")
            res = fstrace.check_and_cleanup(state, {"fs": []}, who)
        finally:
            shutil.rmtree(base, ignore_errors=True)
        self.assertEqual(res[0]["wrote_into_decoy_dir"], [base + "/metrics/rootfile"])
        self.assertFalse(os.path.lexists(base))

    def test_static_rules(self):
        f = {"path": "/usr/libexec/x", "entitlements": {"com.apple.rootless.install.heritable": True},
             "interesting_strings": ["/tmp/.reserved", "/tmp/ticket-XXXXXX", "/tmp/"], "imports": {},
             "signed": True, "hardened_runtime": True, "platform_binary": True}
        tmp = [x for x in rules.evaluate(f) if x.rule == "FS-TMP-RACE"]
        self.assertEqual(tmp[0].severity, "high")
        self.assertEqual(tmp[0].evidence["predictable"], ["/tmp/.reserved"])
        g = {"path": "/usr/bin/q", "entitlements": {"com.apple.security.get-task-allow": True,
                                                    "com.apple.private.tcc.allow": ["kTCCServiceAccessibility"]},
             "signed": True, "hardened_runtime": True, "platform_binary": True}
        tp = [x for x in rules.evaluate(g) if x.rule == "INJ-TASK-PORT"]
        self.assertEqual(tp[0].severity, "low")
        g["platform_binary"] = False
        self.assertNotEqual([x for x in rules.evaluate(g) if x.rule == "INJ-TASK-PORT"][0].severity, "low")


class SipGraphTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mhe_sip_")
        cls.root = os.path.join(cls.tmp, "fs")
        os.makedirs(cls.root)
        fakesys.build(cls.root)
        cls.db = os.path.join(cls.tmp, "scan.db")
        scan(ScanOptions(roots=["/"], sysroot=cls.root, output=cls.db, as_uid=fakesys.ATTACKER_UID, jobs=1, quiet=True))
        cls.con = db.connect(cls.db)
        cls.r = lambda self, p: p.replace(self.root, "")

    @classmethod
    def tearDownClass(cls):
        cls.con.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    PK = "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/Resources/"

    def edges(self):
        return {(self.r(a), self.r(b), k) for a, b, k in
                self.con.execute("SELECT parent_path, child_path, kind FROM spawn_edges")}

    def findings(self, rule):
        return {(self.r(p), sev) for p, sev in self.con.execute("SELECT path, severity FROM findings WHERE rule=?",
                                                                 (rule,))}

    def test_edges_and_negatives(self):
        e = self.edges()
        self.assertIn(("/usr/libexec/system_installd", self.PK + "shove", "name"), e)    # Floro parent -> helper
        self.assertIn(("/usr/bin/sipper", "/usr/bin/perl", "path"), e)
        self.assertFalse(any(c.endswith("unreferenced_tool") for _, c, _ in e))         # same framework, not named
        sk = "/System/Library/PrivateFrameworks/StorageKitX.framework/Versions/A/Resources/"
        self.assertIn((sk + "skxd", sk + "flagtool", "sibling"), e)
        inh = {self.r(p) for (p,) in self.con.execute("SELECT path FROM sip_inheritors")}
        self.assertEqual(inh, {self.PK + "shove", "/usr/bin/perl", sk + "flagtool"})
        # weak (sibling) edge: the inherited finding is capped at medium until a trace confirms it
        self.assertIn((sk + "flagtool", "medium"), self.findings("SIP-FLAG-OPS"))

    def test_inherited_findings(self):
        flag = self.findings("SIP-FLAG-OPS")
        self.assertIn((self.PK + "shove", "high"), flag)
        self.assertFalse(any(p == "/usr/bin/chflagger" for p, _ in flag))              # no SIP power
        self.assertFalse(any(p.endswith("unreferenced_tool") for p, _ in flag))
        self.assertIn(("/usr/bin/perl", "high"), self.findings("SIP-INHERITOR-INTERPRETER"))
        ev = json.loads(self.con.execute("SELECT evidence FROM findings WHERE rule='SIP-FLAG-OPS' AND path LIKE '%shove'").fetchone()[0])
        self.assertTrue(ev["inherited_from"]["root"].endswith("system_installd"))
        self.assertIn("_chflags", ev["symlink_following_calls"])

    def test_observed_edge_confirms(self):
        from machawkeye import sipgraph
        root = self.root + "/usr/libexec/system_installd"
        tool = self.root + self.PK + "unreferenced_tool"
        fstrace.store_observations(self.con, [{"parent": root, "child": tool, "args": tool + " --go", "euid": 0,
                                               "chain": ["/sbin/launchd"], "count": 1}])
        try:
            g = sipgraph.build(self.con)
            got = {(self.r(i["path"]), i["confidence"]) for i in g["inheritors"]}
            self.assertIn((self.PK + "unreferenced_tool", "confirmed"), got)
            self.assertIn((self.PK + "unreferenced_tool", "high"), self.findings("SIP-FLAG-OPS"))
        finally:
            self.con.execute("DELETE FROM exec_observations")
            sipgraph.build(self.con)
        self.assertFalse(any(p.endswith("unreferenced_tool") for p, _ in self.findings("SIP-FLAG-OPS")))

    def test_triggers(self):
        from machawkeye import triggers
        t = triggers.discover(self.con, "system_installd")
        refs = [c for c in t["candidates"] if c["source"] == "reference"]
        self.assertTrue(any("/usr/sbin/installer" in c["detail"] and c["cmd"] == "/usr/sbin/installer -h"
                            for c in refs), refs)
        self.assertTrue(any(c["source"] == "launchd" and "com.apple.system_installd" in c["detail"]
                            for c in t["candidates"]))
        t2 = triggers.discover(self.con, "shove")
        self.assertTrue(any(c["source"] == "parent" and "system_installd" in c["detail"] for c in t2["candidates"]))
        nothing = triggers.discover(self.con, "chflagger")
        self.assertFalse([c for c in nothing["candidates"] if c["source"] in ("parent", "launchd")])

    def test_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main(["sipgraph", "-d", self.db]), 0)
            self.assertEqual(cli.main(["triggers", "-d", self.db, "shove"]), 0)
        out = buf.getvalue()
        self.assertIn("shove", out)
        self.assertIn("SIP-FLAG-OPS", out)


class SipRootStarterTest(unittest.TestCase):
    """A SIP chain only matters if something starts its root; running the last binary by hand gives nothing."""

    def build(self, with_job):
        from machawkeye import correlate, sipgraph
        tmp = tempfile.mkdtemp(prefix="mhe_root_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        root = os.path.join(tmp, "fs")
        apple = dict(platform=0x0e, cs_flags=fakesys.RUNTIME, cms_cns=fakesys.APPLE_CHAIN)
        fakesys.w(root, "/usr/libexec/trampoline", mb.build(
            imports=["_posix_spawn", "_getuid"], identifier="com.apple.trampoline",
            entitlements={"com.apple.rootless.install.heritable": True},
            cstrings=["#!/bin/zsh\n", "/usr/libexec/attach_image"], **apple))
        fakesys.w(root, "/usr/libexec/attach_image", mb.build(
            imports=["_posix_spawn"], identifier="com.apple.attach", cstrings=["/bin/bash"], **apple))
        for sh in ("bash", "zsh"):
            fakesys.w(root, "/bin/" + sh, mb.build(identifier="com.apple." + sh, **apple))
        if with_job:
            fakesys.plist(root, "/System/Library/LaunchDaemons/com.apple.trampoline.plist",
                          {"Label": "com.apple.trampoline", "Program": "/usr/libexec/trampoline", "RunAtLoad": True})
        dbp = os.path.join(tmp, "scan.db")
        scan(ScanOptions(roots=["/"], sysroot=root, output=dbp, as_uid=fakesys.ATTACKER_UID, jobs=1, quiet=True))
        con = db.connect(dbp)
        self.addCleanup(con.close)
        sipgraph.build(con)
        edges = {(a.replace(root, ""), b.replace(root, "")) for a, b in
                 con.execute("SELECT parent_path, child_path FROM spawn_edges")}
        sev = dict(con.execute("SELECT replace(path, ?, ''), severity FROM findings "
                               "WHERE rule='SIP-INHERITOR-INTERPRETER'", (root,)))
        path = next(p for p in correlate.attack_paths(con) if p.target.endswith("/bin/bash"))
        return edges, sev, path

    def test_shebang_is_not_a_child(self):
        edges, sev, _ = self.build(with_job=False)
        self.assertIn(("/usr/libexec/trampoline", "/usr/libexec/attach_image"), edges)
        self.assertIn(("/usr/libexec/attach_image", "/bin/bash"), edges)
        self.assertFalse([e for e in edges if e[1] == "/bin/zsh"], "a '#!/bin/zsh' string is not a spawned program")
        self.assertNotIn("/bin/zsh", sev)

    def test_chain_is_weighed_by_what_starts_its_root(self):
        _, sev, path = self.build(with_job=False)
        self.assertEqual(sev["/bin/bash"], "medium")
        self.assertEqual(path.reachability["confidence"], "low")
        self.assertTrue(path.reachability["how"][0].startswith("via trampoline: no launchd job"))
        _, sev, path = self.build(with_job=True)
        self.assertEqual(sev["/bin/bash"], "high")
        self.assertEqual(path.reachability["confidence"], "high")
        self.assertIn("RunAtLoad", path.reachability["how"][0])


class StartIdleJobTest(unittest.TestCase):
    """auto --active starts an idle launchd job to trace it, and never restarts one that is running."""

    def trace(self, running, rc=0):
        tmp = tempfile.mkdtemp(prefix="mhe_job_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        calls = os.path.join(tmp, "calls")
        with open(os.path.join(tmp, "launchctl"), "w") as fh:
            fh.write("#!/bin/sh\necho \"$@\" >> '%s'\necho 'Could not find service' >&2\nexit %d\n" % (calls, rc))
        os.chmod(os.path.join(tmp, "launchctl"), 0o755)
        es = [sys.executable, "-u", "-c", "import time\nprint('{}')\ntime.sleep(60)"]
        procs = {os.path.realpath("/usr/libexec/d"): [{"pid": 7}]} if running else {}
        with mock.patch.object(fstrace.system, "IS_MACOS", True), mock.patch("os.getuid", return_value=0), \
                mock.patch.object(fstrace, "_which", return_value="eslogger"), \
                mock.patch.object(fstrace, "supported_events", return_value=["exec"]), \
                mock.patch.object(fstrace.system, "running_processes", return_value=procs), \
                mock.patch.object(fstrace, "_start", side_effect=lambda *_: subprocess.Popen(
                    es, stdout=subprocess.PIPE, stderr=subprocess.PIPE)), \
                mock.patch.dict(os.environ, {"PATH": tmp + os.pathsep + os.environ["PATH"]}):
            res = fstrace.run_trace("/usr/libexec/d", 1, None, system.Principal(501, {20}, "a"), {}, with_log=False,
                                    start_job="system/com.apple.d")
        if not os.path.exists(calls):
            return res, []
        with open(calls) as fh:
            return res, fh.read().splitlines()

    def test_starts_only_an_idle_job(self):
        res, calls = self.trace(running=False)
        self.assertEqual(calls, ["kickstart system/com.apple.d"])      # no -k: never kills a running service
        self.assertTrue(res["trigger"]["as_root"])
        self.assertEqual(self.trace(running=True)[1], [])

    def test_failed_start_is_reported(self):
        res, _ = self.trace(running=False, rc=113)
        self.assertIn("kickstart system/com.apple.d` failed (Could not find service)", fstrace.empty_reason(res))

    def test_which_jobs_qualify(self):
        from machawkeye import triggers
        con = sqlite3.connect(":memory:")
        con.row_factory = sqlite3.Row
        con.executescript(db.SCHEMA)

        def job(path, **details):
            bid = con.execute("INSERT INTO binaries(path, realpath) VALUES (?, ?)", (path, path)).lastrowid
            if details:
                con.execute("INSERT INTO launchd_jobs(binary_id, program, details) VALUES (?, ?, ?)",
                            (bid, path, json.dumps(details)))
            return triggers.idle_job(con, path, 501)
        self.assertEqual(job("/x/svc", label="a", domain="system-daemon", mach_services=["a.m"]), "system/a")
        self.assertEqual(job("/x/agent", label="b", domain="system-agent", run_at_load=True), "gui/501/b")
        self.assertIsNone(job("/x/calendar", label="c", domain="system-daemon", start_calendar=True))
        self.assertIsNone(job("/sbin/shutdown", label="d", domain="system-daemon", mach_services=["d.m"]))
        self.assertIsNone(job("/x/nojob"))
        con.close()


class FloroTraceTest(unittest.TestCase):
    """Runtime side of the Floro pattern, from synthetic eslogger events + real symlinks on disk."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mhe_floro_")
        self.apps = os.path.join(self.tmp, "Applications")            # attacker-writable (admin group in reality)
        self.protected = os.path.join(self.tmp, "Library", "Application Support", "com.apple.TCC")
        os.makedirs(self.apps)
        os.makedirs(self.protected)
        self.link = os.path.join(self.apps, "Install macOS Test.app")
        os.symlink(self.protected, self.link)
        if os.getuid() == 0:  # model the unprivileged attacker who planted the link
            self.who = system.Principal(fakesys.ATTACKER_UID, {20}, "attacker", self.tmp)
            os.lchown(self.link, fakesys.ATTACKER_UID, 20)
        else:
            self.who = system.Principal.for_uid(os.getuid())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ev(self, exe, pid, kind, body, euid=0, ppid=1):
        return json.dumps({"process": {"executable": {"path": exe}, "ppid": ppid,
                                       "audit_token": {"pid": pid, "euid": euid}}, "event": {kind: body}})

    def test_followed_symlink_setflags_is_critical(self):
        shove = "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/Resources/shove"
        lines = [
            self.ev("/usr/libexec/system_installd", 40, "exec",
                    {"target": {"executable": {"path": shove}, "audit_token": {"pid": 41, "euid": 0}},
                     "args": [shove, "--remove-restricted", self.link]}),
            self.ev(shove, 41, "setflags", {"target": {"path": self.protected}, "flags": 0}),
            self.ev(shove, 41, "setflags", {"target": {"path": "/System/Library/Foo"}, "flags": 0}),
        ]
        res = fstrace.parse(lines, shove)
        self.assertEqual(res["parents"][0]["parent"], "/usr/libexec/system_installd")
        flagged = fstrace.assess(res, self.who, True)
        top = flagged[0]
        self.assertEqual(top["severity"], "critical")
        self.assertEqual(top["via_symlink"], self.link)
        self.assertIn("followed attacker symlink", top["issue"])
        sysf = [f for f in flagged if f["path"] == "/System/Library/Foo"][0]
        self.assertEqual(sysf["severity"], "high")                       # SIP path, no attacker link involved

    def test_permission_change_on_own_protected_file_is_routine(self):
        body = {"target": {"path": "/System/Library/Foo.db"}, "mode": 0o600}
        flagged = fstrace.assess(fstrace.parse([self.ev("/x/d", 41, "setmode", body)], "/x/d"), self.who, True)
        self.assertEqual([f["severity"] for f in flagged], ["low"])
        # the same change through a link the attacker planted is still the real thing
        body = {"target": {"path": self.protected}, "mode": 0o600}
        lines = [self.ev("/usr/libexec/p", 40, "exec", {"target": {"executable": {"path": "/x/d"}, "audit_token":
                                                                  {"pid": 41, "euid": 0}}, "args": ["d", self.link]}),
                 self.ev("/x/d", 41, "setmode", body)]
        self.assertEqual(fstrace.assess(fstrace.parse(lines, "/x/d"), self.who, True)[0]["severity"], "critical")

    def test_admin_only_access_is_labelled(self):
        shared = os.path.join(self.tmp, "Shared")
        os.makedirs(shared)
        path = os.path.join(shared, "key")
        open(path, "w").close()
        gid = os.stat(path).st_gid
        who = system.Principal(fakesys.ATTACKER_UID + 7, {gid}, "admin", self.tmp)
        lines = [self.ev("/x/d", 41, "open", {"file": {"path": path}, "fflag": 1})]
        for mode, admin_only in ((0o664, True), (0o666, False)):
            os.chmod(shared, 0o755)
            os.chmod(path, mode)
            with mock.patch.object(system, "ADMIN_GID", gid), mock.patch.object(fstrace, "WORLD_WRITABLE", ()):
                f = fstrace.assess(fstrace.parse(lines, "/x/d"), who, True)[0]
            self.assertEqual((f["severity"], f["admin_only"], f["why"]), ("medium", admin_only, "file writable"))
            self.assertEqual("[only as an admin user]" in f["issue"], admin_only)

    def test_no_symlink_no_critical(self):
        os.unlink(self.link)
        os.makedirs(self.link)                                            # a real dir, not a link
        lines = [self.ev("/x/shove", 41, "setflags", {"target": {"path": self.protected}, "flags": 0})]
        flagged = fstrace.assess(fstrace.parse(lines, "/x/shove"), self.who, True)
        self.assertFalse([f for f in flagged if f["severity"] == "critical"])

    def test_unprivileged_process_ignored(self):
        lines = [self.ev("/x/tool", 9, "setflags", {"target": {"path": self.link}, "flags": 0}, euid=501)]
        self.assertEqual(fstrace.assess(fstrace.parse(lines, "/x/tool", {9}), self.who, False), [])

    def test_log_paths_and_exec_tree(self):
        self.assertEqual(fstrace.log_paths(["moving '/Applications/Install macOS X.app' to /Library/Foo."]),
                         ["/Applications/Install macOS X.app", "/Library/Foo"])
        lines = [
            self.ev("/sbin/launchd", 1, "exec", {"target": {"executable": {"path": "/usr/libexec/system_installd"},
                                                            "audit_token": {"pid": 40, "euid": 0}}, "args": ["sid"]}),
            self.ev("/usr/libexec/system_installd", 40, "fork", {"child": {"audit_token": {"pid": 41}}}),
            self.ev("/usr/libexec/system_installd", 41, "exec", {"target": {"executable": {"path": "/x/shove"},
                                                                            "audit_token": {"pid": 41, "euid": 0}},
                                                                 "args": ["shove", "/a"]}, ppid=40),
        ]
        obs = {(o["parent"], o["child"]) for o in fstrace.parse_exec_tree(lines)}
        self.assertIn(("/usr/libexec/system_installd", "/x/shove"), obs)
        self.assertIn(("/sbin/launchd", "/usr/libexec/system_installd"), obs)


class MultiprocessingSafetyTest(unittest.TestCase):
    """The scanner's worker pool must survive the 'spawn' start method (macOS)."""

    def test_mhe_launcher_has_main_guard(self):
        # Without this guard, every spawned worker re-runs the launcher -> a fresh
        # scan each -> RuntimeError, and the parent wrote an empty DB as success.
        mhe = os.path.join(os.path.dirname(HERE), "mhe")
        with open(mhe) as fh:
            src = fh.read()
        self.assertIn('if __name__ == "__main__":', src)
        guard = src.index('if __name__ == "__main__":')
        self.assertLess(guard, src.index("sys.exit(main())"),
                        "main() must be called only under the __main__ guard")

    def test_scan_under_spawn_via_launcher(self):
        """End-to-end: ./mhe scan under forced 'spawn' must use the pool and really scan."""
        tmp = tempfile.mkdtemp(prefix="mhe_spawn_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        root = os.path.join(tmp, "fs")
        # > 50 Mach-O executables so _analyze_all takes the ProcessPoolExecutor path
        d = os.path.join(root, "usr/libexec/mhetest")
        os.makedirs(d)
        for i in range(60):
            fp = os.path.join(d, "t%02d" % i)
            with open(fp, "wb") as fh:
                fh.write(mb.build(identifier="com.test.t%02d" % i))
            os.chmod(fp, 0o755)  # discovery only sniffs executable files outside macOS dirs
        db_path = os.path.join(tmp, "spawn.db")
        env = dict(os.environ, MACHAWKEYE_MP_START="spawn", PYTHONPATH=os.path.dirname(HERE))
        p = subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), "mhe"), "scan",
                            "--sysroot", root, "-o", db_path, "-j", "4", "--as-uid", "501", "-q"],
                           capture_output=True, text=True, env=env, timeout=180)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        self.assertNotIn("bootstrapping phase", p.stderr)
        con = db.connect(db_path)
        try:
            n = con.execute("SELECT COUNT(*) FROM binaries").fetchone()[0]
        finally:
            con.close()
        self.assertGreaterEqual(n, 50, "pool path did not scan the binaries (spawn re-entrancy?)")

    def test_broken_pool_falls_back_to_serial(self):
        from machawkeye import scanner
        from concurrent.futures.process import BrokenProcessPool

        class _DeadPool:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                raise BrokenProcessPool("simulated")

            def __exit__(self, *a):
                return False

        paths = ["/bin/" + c for c in ("a", "b", "c")] * 30  # >= 50, forces the pool path
        prog = scanner.Progress(quiet=True)
        opts = ScanOptions(jobs=4, sysroot="/nonexistent-sysroot")
        orig = scanner.ProcessPoolExecutor
        scanner.ProcessPoolExecutor = _DeadPool
        try:
            res = scanner._analyze_all(paths, system.Principal.current(), opts, prog)
        finally:
            scanner.ProcessPoolExecutor = orig
        self.assertEqual(len(res), len(paths))        # nothing silently dropped
        self.assertTrue(getattr(prog, "pool_broken", False))


class TriggerSafetyAndErrorsTest(unittest.TestCase):
    def test_unsafe_clis_are_not_auto(self):
        from machawkeye import triggers
        triggers.SYSROOT["v"] = "/"
        who = system.Principal.current()
        for danger in ("/sbin/launchd", "/usr/bin/sysdiagnose", "/usr/sbin/diskutil"):
            d = triggers._launchable(None, danger, who)
            self.assertIsNotNone(d)
            self.assertEqual(d["safety"], "manual", "%s should not be auto-run" % danger)
        ok = triggers._launchable(None, "/usr/bin/some_harmless_tool", who)
        self.assertEqual(ok["safety"], "auto")
        app = triggers._launchable(None, "/Applications/App Store.app/Contents/MacOS/App Store", who)
        self.assertEqual(app["safety"], "manual")

    def test_readonly_database_reports_cleanly(self):
        import sqlite3
        from machawkeye import cli
        tmp = tempfile.mkdtemp(prefix="mhe_ro_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        dbp = os.path.join(tmp, "x.db")
        db.init(dbp).close()
        orig = cli.cmd_overview

        def boom(a):
            raise sqlite3.OperationalError("attempt to write a readonly database")

        cli.cmd_overview = boom
        buf = io.StringIO()
        try:
            from contextlib import redirect_stderr
            with redirect_stderr(buf):
                rc = cli.main(["overview", "-d", dbp])
        finally:
            cli.cmd_overview = orig
        self.assertEqual(rc, 1)
        self.assertIn("read-only", buf.getvalue())
        self.assertNotIn("Traceback", buf.getvalue())


class CorrelateTest(unittest.TestCase):
    """The correlation brain: findings -> ranked door -> pivots -> prize paths."""

    @classmethod
    def setUpClass(cls):
        from machawkeye import correlate, sipgraph
        cls.correlate = correlate
        cls.tmp = tempfile.mkdtemp(prefix="mhe_corr_")
        cls.root = os.path.join(cls.tmp, "fs")
        os.makedirs(cls.root)
        fakesys.build(cls.root)
        cls.db = os.path.join(cls.tmp, "scan.db")
        scan(ScanOptions(roots=["/"], sysroot=cls.root, output=cls.db, as_uid=fakesys.ATTACKER_UID, jobs=1, quiet=True))
        cls.con = db.connect(cls.db)
        sipgraph.build(cls.con)
        cls.paths = correlate.attack_paths(cls.con, min_severity="medium", limit=200)
        cls.by_target = {p.target.replace(cls.root, ""): p for p in cls.paths}

    @classmethod
    def tearDownClass(cls):
        cls.con.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_paths_assembled_and_ranked(self):
        self.assertTrue(self.paths)
        # ranked by score within the top (confirmed first, then score)
        scores = [p.score for p in self.paths if not p.verdict]
        self.assertEqual(scores, sorted(scores, reverse=True))
        # critical paths outrank the lowest ones
        self.assertEqual(self.paths[0].severity, "critical")

    def test_severity_leads_the_ranking(self):
        # a critical finding must never sink below a lower-severity one, or `auto` would
        # never reach the most serious leads. Among unverified paths severity is non-increasing.
        order = [rules.SEVERITY_ORDER.index(p.severity) for p in self.paths if not p.verdict]
        self.assertEqual(order, sorted(order))

    def test_commands_carry_db_and_real_uid(self):
        from machawkeye import correlate
        paths = correlate.attack_paths(self.con, min_severity="medium", db_path="/tmp/custom.db")
        allcmds = [c for p in paths for c in p.next_commands]
        self.assertTrue(allcmds)
        self.assertTrue(any("-d '/tmp/custom.db'" in c for c in allcmds), "commands omit -d <db>")
        # a launchctl trigger must use a numeric uid, not an unexpanded $(id -u)
        trigs = [p.reachability.get("trigger") or "" for p in paths]
        self.assertFalse(any("$(id -u)" in t for t in trigs), "trigger has an unexpanded $(id -u)")

    def test_active_door_picks_a_probeable_secondary(self):
        # regression: a path whose easiest door has no unattended test (DYLD_INSERT) must still
        # be verified through a later door that does (a task port), not skipped entirely.
        from machawkeye import auto
        import types
        e_insert = types.SimpleNamespace(rule="INJ-DYLD-INSERT", kind="inject-dylib", finding_id=1, verdict=None)
        e_port = types.SimpleNamespace(rule="INJ-TASK-PORT", kind="ipc", finding_id=2, verdict=None)
        path = types.SimpleNamespace(entries=[e_insert, e_port])
        picked = auto._pick_active_door(path, is_root=False)
        self.assertIsNotNone(picked, "a probeable secondary door was skipped")
        self.assertEqual(picked[0].rule, "INJ-TASK-PORT")
        self.assertTrue(picked[1].get("probe"))
        # with no runnable door at all, we get None
        only_insert = types.SimpleNamespace(entries=[e_insert])
        self.assertIsNone(auto._pick_active_door(only_insert, is_root=False))
        # a trace-only door needs root: skipped without it, taken with it
        e_trace = types.SimpleNamespace(rule="FS-LAUNCHD-WRITABLE", kind="fs-write", finding_id=3, verdict=None)
        trace_path = types.SimpleNamespace(entries=[e_trace])
        self.assertIsNone(auto._pick_active_door(trace_path, is_root=False))
        self.assertIsNotNone(auto._pick_active_door(trace_path, is_root=True))

    @staticmethod
    def _trace_checks(fs_status, fs_detail, probe=None, flagged=(), results=()):
        out = [{"id": "fs", "status": fs_status, "detail": fs_detail, "evidence": {"flagged": list(flagged)}}]
        if probe:
            out.append({"id": "probe_tmp", "status": probe, "detail": "probe", "evidence": {"results": list(results)}})
        return out

    def test_trace_outcome_separates_no_data_from_a_real_result(self):
        from machawkeye import verify
        T, M, I, R = self._trace_checks, verify.MANUAL, verify.INFO, verify.REFUTED
        idle = "the target did not run during the trace: find a trigger"
        medium = {"severity": "medium", "op": "open", "path": "/tmp/x", "issue": "editable"}
        low = dict(medium, severity="low")
        cases = [("no-data", T(M, idle, M)), ("not-reached", T(I, "ops", M)), ("safe", T(I, "ops", R)),
                 ("lead", T(I, "ops", M, [medium])), ("not-reached", T(I, "ops", M, [low])),
                 ("lead", T(I, "ops", M, results=[{"read_only": True}])), ("nothing", T(I, "ops", I))]
        for code, checks in cases:
            self.assertEqual(verify.outcome(M, checks)["code"], code)
        self.assertEqual(verify.outcome(M, cases[0][1])["text"], idle)
        self.assertEqual(verify.outcome(verify.CONFIRMED, cases[0][1])["code"], "confirmed")
        # never traced: no outcome at all, so nothing is counted as tested
        self.assertIsNone(verify.outcome(M, []))
        self.assertIsNone(verify.outcome(M, T(M, "not traced (add --trace SECONDS)")))

    def test_auto_reports_how_each_trace_ended(self):
        from machawkeye import auto, correlate, triggers, ui, verify, views
        con = sqlite3.connect(":memory:")
        self.con.commit()
        self.con.backup(con)
        con.row_factory = sqlite3.Row
        idle = "the target did not run during the trace: find a trigger"

        def fake_verify(_con, f, _opts):
            v = verify.Verification(f["id"], f["rule"], f["path"], f["severity"], f["severity"])
            v.checks = [verify.Check("fs", "fs", verify.MANUAL, idle, {"flagged": []})]
            return v
        live = views.overview(con)
        live["meta"]["sysroot"] = "/"
        lines = []
        with mock.patch.object(auto.system, "IS_MACOS", True), mock.patch("os.getuid", return_value=0), \
                mock.patch.object(auto.views, "overview", return_value=live), \
                mock.patch.object(triggers, "auto"), mock.patch.object(auto, "_active_opts_for",
                                                                       return_value={"trace": 1}), \
                mock.patch.object(verify, "verify_finding", side_effect=fake_verify):
            res = auto.run(con, {"active": True, "active_limit": 2}, log=lines.append)
        self.assertEqual(res["verified"], 2)
        self.assertEqual(sum(idle in x for x in lines), 2, "each verification must log how it ended")
        self.assertEqual(res["summary"]["outcomes"], {"no-data": 2})
        self.assertEqual(res["summary"]["refuted_doors"], 0)
        buf = io.StringIO()
        with redirect_stdout(buf):
            correlate.render_text(res["paths"], ui)
        out = buf.getvalue()
        self.assertIn("2 tested without a verdict", out)
        self.assertNotIn("none verified yet", out)
        self.assertIn("rules nothing out", out)
        self.assertIn("tested: no usable trace", correlate.render_markdown(res["paths"]))
        self.assertNotIn("report --finding", out)
        con.close()

    def test_refuted_door_rolls_up_and_counts_without_closing_a_live_path(self):
        from machawkeye import correlate
        E = correlate.Entry
        insert = E(1, "INJ-DYLD-INSERT", "DYLD_INSERT", "t", "critical", 60, "inject-dylib", "", "")
        port_ref = E(2, "INJ-TASK-PORT", "task port", "t", "info", 70, "ipc", "false-positive", "")
        # a live door plus a refuted one: path stays open, not false-positive
        self.assertEqual(correlate._rollup_verdict([insert, port_ref]), "")
        # every door refuted: the path is closed
        self.assertEqual(correlate._rollup_verdict([port_ref]), "false-positive")
        # a confirmed door wins over everything
        conf = E(3, "FS-LAUNCHD-WRITABLE", "launchd", "t", "critical", 95, "fs-write", "confirmed", "")
        self.assertEqual(correlate._rollup_verdict([conf, port_ref]), "confirmed")
        # the summary surfaces the ruled-out door so an --active run shows its work
        path = correlate.AttackPath(
            target="/x", is_apple=False, prize="root", prize_caps=[], prize_score=80,
            entries=[insert, port_ref], pivots=[], reachability={}, severity="critical",
            confidence="high", verdict="", score=1.0, finding_ids=[1, 2], next_commands=[])
        self.assertEqual(correlate.summary([path])["refuted_doors"], 1)

    def test_active_dedup_groups_vendor_copies_but_not_distinct_products(self):
        from machawkeye import correlate
        # 13 .NET copies share a product id (hash stripped); two other MS products stay distinct
        def path(ident):
            e = correlate.Entry(1, "INJ-TASK-PORT", "task port", "t", "critical", 70, "ipc")
            return correlate.AttackPath(
                target="/x/" + ident, is_apple=False, prize="root", prize_caps=[], prize_score=80,
                entries=[e], pivots=[], reachability={}, severity="critical", confidence="high",
                verdict="", score=1.0, finding_ids=[1], next_commands=[], identifier=ident,
                team_id="UBF8T346G9")
        made = [path("dotnet-%08xabcd" % i) for i in range(13)]
        made += [path("com.microsoft.VSCode"), path("com.microsoft.edgemac")]
        keys = {correlate.group_key(p, p.entries[0].rule) for p in made}
        # 13 dotnet copies collapse to one; the two other products keep their own slots
        self.assertEqual(len(keys), 3)

    def test_sibling_copy_annotated_when_one_is_tested(self):
        from machawkeye import correlate
        def path(ident, verdict):
            e = correlate.Entry(1, "INJ-TASK-PORT", "task port", "t", "critical", 70, "ipc", verdict=verdict)
            return correlate.AttackPath(
                target="/x/" + ident, is_apple=False, prize="root", prize_caps=[], prize_score=80,
                entries=[e], pivots=[], reachability={}, severity="critical", confidence="high",
                verdict="", score=1.0, finding_ids=[1], next_commands=[], identifier=ident,
                team_id="UBF8T346G9")
        tested = path("dotnet-aaaaaaaa11", "false-positive")
        sibling = path("dotnet-bbbbbbbb22", "")
        other = path("com.microsoft.VSCode", "")
        correlate.annotate_siblings([tested, sibling, other])
        self.assertIn("equivalent copy", sibling.entries[0].note)
        self.assertEqual(sibling.entries[0].verdict, "", "a sibling must not be marked refuted")
        self.assertEqual(other.entries[0].note, "", "an unrelated product must not be annotated")
        # a copy whose door was ruled out elsewhere is demoted below an untouched same-sev lead
        self.assertLess(sibling.score, other.score)

    def test_dylib_hijack_into_root_daemon(self):
        p = self.by_target.get("/usr/libexec/tccdeputyd")
        self.assertIsNotNone(p, "no path for tccdeputyd")
        self.assertEqual(p.prize, "root")
        self.assertIn("INJ-DYLIB-HIJACK", [e.rule for e in p.entries])
        # doors are ranked easiest-first (confirmed ones float up, then ease). The exact top door
        # depends on the host's permission model (a writable launchd job may outrank a dylib hijack
        # on macOS), so assert the ordering invariant rather than a specific rule.
        unverified = [e for e in p.entries if not e.verdict]
        self.assertEqual([e.ease for e in unverified], sorted((e.ease for e in unverified), reverse=True))
        # reachable via its mach service
        self.assertTrue(any("mach service" in h for h in p.reachability["how"]))

    def test_multiple_doors_grouped_under_one_target(self):
        p = self.by_target.get("/Library/PrivilegedHelperTools/com.vendor.helper")
        self.assertIsNotNone(p)
        ruleset = {e.rule for e in p.entries}
        self.assertIn("FS-LAUNCHD-WRITABLE", ruleset)
        self.assertTrue(len(p.entries) >= 2, "doors not grouped: %s" % ruleset)

    def test_writable_launchd_plist_is_root(self):
        p = next((v for k, v in self.by_target.items() if k.endswith("com.vendor.updater.plist")), None)
        self.assertIsNotNone(p, "no writable-plist path")
        self.assertEqual(p.prize, "root")
        self.assertTrue(any("RunAtLoad" in h or "launchd" in h for h in p.reachability["how"]))
        self.assertTrue(p.reachability["trigger"])

    def test_writable_agent_plist_is_not_root(self):
        """Agents run as the user who logs in: a writable agent plist gives their session, not root."""
        db_copy = os.path.join(self.tmp, "agent.db")
        shutil.copy(self.db, db_copy)
        con = db.connect(db_copy)
        try:
            con.execute("UPDATE launchd_jobs SET domain='agent', user='(console user)' "
                        "WHERE plist_path LIKE '%com.vendor.updater.plist'")
            p = next(p for p in correlate.attack_paths(con) if p.target.endswith("com.vendor.updater.plist"))
        finally:
            con.close()
        self.assertEqual((p.prize, p.prize_score), ("user session", 30))

    def test_floro_sip_inheritance_pivot(self):
        """system_installd -> shove: the reference SIP-inheritance chain is spliced as a pivot."""
        p = next((v for k, v in self.by_target.items() if k.endswith("/Resources/shove")), None)
        self.assertIsNotNone(p, "no shove path")
        self.assertEqual(p.prize, "SIP bypass")
        self.assertTrue(p.pivots, "no SIP pivot on shove")
        self.assertIn("system_installd", p.pivots[0].label)
        self.assertIn("shove", p.pivots[0].label)

    def test_verdict_confirmed_boosts_and_reorders(self):
        from machawkeye import correlate
        p = self.by_target["/usr/libexec/tccdeputyd"]
        fid = p.finding_ids[0]
        base = correlate.attack_paths(self.con, min_severity="medium")
        base_score = {x.target: x.score for x in base}[p.target]
        # confirm the top finding of this path, re-correlate: it must be marked confirmed, score up, and float to the top
        v = verify.verify_finding(self.con, verify.resolve_finding(self.con, str(fid))[0], {})
        verify.save(self.con, v, {})
        after = correlate.attack_paths(self.con, min_severity="medium")
        cp = {x.target: x for x in after}[p.target]
        self.assertEqual(cp.verdict, "confirmed")
        self.assertEqual(cp.entries[0].verdict, "confirmed")
        self.assertGreater(cp.score, base_score)
        self.assertEqual(after[0].verdict, "confirmed")

    def test_false_positive_door_excluded(self):
        from machawkeye import correlate
        # a refuted finding must not seed a path on its own
        paths = correlate.attack_paths(self.con, min_severity="low")
        for p in paths:
            self.assertNotEqual(p.verdict, "false-positive")

    def test_render_and_report_integration(self):
        from machawkeye import correlate, ui
        md = correlate.render_markdown(self.paths)
        self.assertIn("correlated attack paths", md.lower())
        self.assertIn("->", md)
        buf = io.StringIO()
        with redirect_stdout(buf):
            correlate.render_text(self.paths, ui, limit=5, verbose=True)
        self.assertIn("Attack paths", buf.getvalue())
        rep = report.markdown(self.con, "low")
        self.assertIn("Correlated attack paths", rep)

    def test_cli_auto_offline_and_paths(self):
        for argv in (["paths", "-d", self.db, "-s", "high"],
                     ["auto", "--no-scan", "-o", self.db, "--active", "-s", "high", "-q"]):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(argv)
            self.assertEqual(rc, 0)
            self.assertIn("->", buf.getvalue())
        # --json is machine readable
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli.main(["paths", "-d", self.db, "--json"])
        payload = json.loads(buf.getvalue())
        self.assertIn("paths", payload)
        self.assertIn("summary", payload)

    def test_server_api_paths(self):
        httpd, app = make_server(self.db, "127.0.0.1", 0)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            req = urllib.request.Request("http://127.0.0.1:%d/api/paths?min=high" % port,
                                         headers={"X-MHE-Token": app.token, "Host": "127.0.0.1"})
            data = json.loads(urllib.request.urlopen(req, timeout=5).read())
            self.assertIn("paths", data)
            self.assertIn("summary", data)
            self.assertTrue(all("prize" in p for p in data["paths"]))
        finally:
            httpd.shutdown()
            httpd.server_close()


class CodeScanTest(unittest.TestCase):
    """How the code opens a fixed temp path, read from arm64 instructions."""
    OPEN, HELPER, CODE, TEXT = 0x9000, 0x9100, 0x1000, 0x2000  # stub, internal function, code and string addresses

    def uses(self, build, path="/tmp/x"):
        """``build(emit, here)`` writes the instructions; returns (calls that got the path, lost references)."""
        words = []
        build(lambda *w: words.extend(w), lambda: self.CODE + 4 * len(words))
        code = types.SimpleNamespace(tracked={self.TEXT: path}, names={self.OPEN: "_open"}, gates=frozenset(),
                                     lows={self.TEXT & 0xFFF: {path}}, pointers={}, selectors={},
                                     paths_at=lambda a: {path} if a == self.TEXT else set())
        fn = codescan._Function(words, self.CODE, code)
        fn.run()
        got = [codescan.classify(None, name, 0, st, path) for _pc, name, _to, st in fn.calls if 0 in st and st[0][1]]
        return got, bool(fn.suspects or fn.lost or set(fn.sites) - fn.used)

    def path_in(self, reg, pc):  # adr reg, TEXT
        off = self.TEXT - pc
        return 0x10000000 | (off & 3) << 29 | (off >> 2) << 5 | reg

    @staticmethod
    def flags(value, reg=1):  # movz + movk
        return [0x52800000 | (value & 0xFFFF) << 5 | reg, 0x72A00000 | (value >> 16) << 5 | reg]

    @staticmethod
    def call(target, pc):
        return 0x94000000 | ((target - pc) >> 2) & 0x3FFFFFF

    def one_open(self, flags):
        def build(emit, here):
            emit(self.path_in(0, here()), *self.flags(flags))
            emit(self.call(self.OPEN, here()), 0xD65F03C0)  # ret
        return build

    def test_open_flags_decide_the_verdict(self):
        for flags, kind, nested in ((0x601, "write", "write"),            # O_WRONLY|O_CREAT|O_TRUNC
                                    (0xE01, "safe", "write"),             # + O_EXCL
                                    (0x701, "nofollow", "write"),         # + O_NOFOLLOW: a hard link still works
                                    (0x20000601, "nofollow", "nofollow"),  # + O_NOFOLLOW_ANY
                                    (0x20000A01, "safe", "safe"),
                                    (0x0, "read", "read"),
                                    (0x100000, "unknown", "unknown")):    # O_DIRECTORY
            got, lost = self.uses(self.one_open(flags))
            self.assertEqual(([k for k, _ in got], lost), ([kind], False), hex(flags))
            got, _ = self.uses(self.one_open(flags), "/tmp/dir/x")  # someone else may own /tmp/dir
            self.assertEqual([k for k, _ in got], [nested], hex(flags))

    def test_flags_chosen_at_run_time_are_not_guessed(self):
        def build(emit, here):
            emit(self.path_in(0, here()), *self.flags(0xE01))
            emit(0x34000000 | 3 << 5 | 2)     # cbz w2, +12: skips the next two instructions
            emit(*self.flags(0x601))
            emit(self.call(self.OPEN, here()), 0xD65F03C0)
        got, _ = self.uses(build)
        self.assertEqual([k for k, _ in got], ["unknown"])

    def test_references_that_escape_are_reported(self):
        def stored(emit, here):
            emit(self.path_in(8, here()), 0xF90003E8, 0xD65F03C0)  # str x8, [sp]
        self.assertEqual(self.uses(stored), ([], True))

        def handed_over(emit, here):
            emit(self.path_in(0, here()))
            emit(self.call(self.HELPER, here()), 0xD65F03C0)
        self.assertEqual([k for k, _ in self.uses(handed_over)[0]], ["unknown"])

        def half_seen(emit, here):  # add x0, x8, #low bits of the string, with x8 unknown
            emit(0x91000000 | (self.TEXT & 0xFFF) << 10 | 8 << 5)
        self.assertEqual(self.uses(half_seen), ([], True))

        def copied(emit, here):  # ldr q0, [x8]: the text itself is read, as an inlined strcpy does
            emit(self.path_in(8, here()), 0x3DC00100, 0xD65F03C0)
        self.assertEqual(self.uses(copied), ([], True))

    def test_rule_lowers_only_what_is_understood(self):
        def severity(**verdicts):
            uses = {"/tmp/" + p: {"verdict": v, "unresolved": 0, "uses": [
                {"kind": "write" if v == "write" else "safe", "call": "open()", "at": "0x1"}]}
                for p, v in verdicts.items() if v}
            f = {"path": "/usr/libexec/x", "run_as_root": True, "imports": {}, "tmp_uses": uses,
                 "interesting_strings": ["/tmp/" + p for p in verdicts]}
            return [x for x in rules.evaluate(f) if x.rule == "FS-TMP-RACE"][0]
        self.assertEqual(severity(a="safe", b="safe").severity, "low")
        self.assertEqual(severity(a="safe", b="limited").severity, "medium")
        self.assertEqual(severity(a="safe", b="unknown").severity, "high")
        self.assertEqual(severity(a="safe", b=None).severity, "high")  # no code reference found
        found = severity(a="safe", b="write")
        self.assertEqual(found.severity, "high")
        self.assertIn("/tmp/b: open() (a planted link can redirect the write)", found.detail)

    def test_redirectable_write_is_an_easier_door(self):
        def finding(**use):
            return {"evidence": {"uses": {"/tmp/a": {"verdict": "write", "uses": [dict(use, call="open()")]}}}}
        self.assertTrue(correlate._redirectable_write(finding(kind="write")))
        self.assertFalse(correlate._redirectable_write(finding(kind="write", gated=True)))
        self.assertFalse(correlate._redirectable_write(finding(kind="safe")))
        self.assertFalse(correlate._redirectable_write({"evidence": {}}))

    SOURCE = """
        int open(const char *, int, ...); int close(int); int access(const char *, int);
        int snprintf(char *, unsigned long, const char *, ...); int os_variant_has_internal_content(const char *);
        #define NEW __attribute__((noinline))
        NEW void a(void) { close(open("/tmp/follows", 0x601, 0600)); }
        NEW void b(void) { close(open("/var/tmp/exclusive", 0xe01, 0600)); }
        NEW void c(int n) { char p[99]; snprintf(p, 99, "%s.%d", "/tmp/built", n); close(open(p, 0x601, 0600)); }
        const char *const table[] = {"/tmp/in_table", "/tmp/other"};
        NEW void d(int n) { close(open(table[n], 0xe01, 0600)); close(open("/tmp/in_table", 0xe01, 0600)); }
        NEW void e(void) { if (os_variant_has_internal_content("x")) close(open("/tmp/gated", 0x601, 0600)); }
        NEW void f(void) { access("/tmp/checked", 0); }
        NEW void g(int n) { access(n ? "run /tmp/checked2" : "/tmp/checked2", 0); }
        NEW void h(void) { if (!access("/tmp/folder", 0)) close(open("/tmp/folder/file", 0x601, 0600)); }
        NEW int helper(const char *p, int flags) { int fd = open(p, flags, 0600); close(fd); return fd * 2; }
        NEW void i(void) { helper("/tmp/helper_safe", 0xe01); helper("/tmp/helper_write", 0x601); }
        int *__error(void); char *strdup(const char *); void free(void *);
        NEW int fresh(const char *p) {
            *__error() = 0;  // p is still in its argument register here
            char *q = strdup(p); int fd = open(q, 0xe01, 0600); free(q); return fd + 1;
        }
        NEW void j(void) { fresh("/tmp/copied"); }
        int main(int n, char **v) { a(); b(); c(n); d(n); e(); f(); g(n); h(); i(); j(); return 0; }
    """
    OBJC = """
        __attribute__((objc_root_class)) @interface NSObject @end
        @interface NSString : NSObject @end
        @interface NSURL : NSObject + (NSURL *)fileURLWithPath:(NSString *)p; @end
        @interface NSData : NSObject
        + (NSData *)dataWithContentsOfFile:(NSString *)p;
        - (signed char)writeToURL:(NSURL *)u atomically:(signed char)a;
        - (signed char)writeToFile:(NSString *)p atomically:(signed char)a;
        @end
        int main(void) {
            NSData *d = [NSData dataWithContentsOfFile:@"/tmp/read"];
            [d writeToFile:@"/tmp/file" atomically:1];
            return [d writeToURL:[NSURL fileURLWithPath:@"/tmp/url"] atomically:1];
        }
    """

    def compiled(self, source, ext, whole=False):
        lld = shutil.which("ld64.lld") or shutil.which("ld64.lld-18")
        if not shutil.which("clang") or not (sys.platform == "darwin" or lld):
            self.skipTest("no compiler for macOS binaries")
        tmp = tempfile.mkdtemp(prefix="mhe_code_")
        try:
            src, obj, out = (os.path.join(tmp, n) for n in ("t" + ext, "t.o", "t"))
            with open(src, "w") as fh:
                fh.write(source)
            cc = ["clang", "-target", "arm64-apple-macos13", "-Os", "-w"]
            cc.append("-fobjc-arc" if ext == ".m" else "-fno-builtin")
            subprocess.check_call(cc + ["-c", src, "-o", obj])
            if sys.platform == "darwin":
                subprocess.check_call(cc + ["-Wl,-undefined,dynamic_lookup", "-framework", "Foundation", obj, "-o", out])
            else:
                subprocess.check_call([lld, "-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-undefined",
                                       "dynamic_lookup", "-fixup_chains", "-e", "_main", "-o", out, obj])
            found = macho.parse(out).preferred
            return found if whole else found.tmp_uses
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_compiled_c(self):
        uses = self.compiled(self.SOURCE, ".c")
        self.assertEqual({p: u["verdict"] for p, u in uses.items()}, {
            "/tmp/follows": "write", "/var/tmp/exclusive": "safe", "/tmp/built": "unknown", "/tmp/in_table": "unknown",
            "/tmp/other": "unknown", "/tmp/gated": "write", "/tmp/checked": "safe", "/tmp/checked2": "unknown",
            "/tmp/folder": "unknown", "/tmp/folder/file": "write",
            "/tmp/helper_safe": "safe", "/tmp/helper_write": "write", "/tmp/copied": "safe"})
        self.assertEqual(uses["/tmp/follows"]["uses"][0]["call"], "open(O_WRONLY|O_CREAT|O_TRUNC)")
        self.assertTrue(uses["/tmp/gated"]["uses"][0]["gated"])
        self.assertNotIn("gated", uses["/tmp/follows"]["uses"][0])

    def test_compiled_objc(self):
        uses = self.compiled(self.OBJC, ".m")
        self.assertEqual({p: (u["verdict"], u["uses"][0]["call"]) for p, u in uses.items()}, {
            "/tmp/read": ("limited", "dataWithContentsOfFile:"), "/tmp/file": ("write", "writeToFile:atomically:"),
            "/tmp/url": ("write", "writeToURL:atomically:")})


class PatternRulesTest(unittest.TestCase):
    """Rules taken from historical bugs: each one on the shape of the real case and on its usual false lead."""
    FDA = {"com.apple.private.tcc.allow": ["kTCCServiceSystemPolicyAllFiles"]}

    def ev(self, rule, **facts):
        f = dict({"path": "/usr/libexec/x", "signed": True, "hardened_runtime": True, "platform_binary": True,
                  "is_apple": True, "entitlements": {}, "imports": {}}, **facts)
        found = [x for x in rules.evaluate(f) if x.rule == rule]
        self.assertFalse(f.get("errors"), f.get("errors"))
        return found[0].severity if found else None

    def server(self, rule, imports=(), **facts):
        return self.ev(rule, imports=dict({"xpc_server": ["_xpc_main"]}, **dict(imports)), run_as_root=True,
                       mach_services=["com.x"], **facts)

    def test_path_check(self):
        imp = {"static_code": ["_SecStaticCodeCreateWithPath"], "pid_to_path": ["_proc_pidpath"]}
        self.assertEqual(self.server("XPC-PATH-CHECK", imp), "medium")
        self.assertEqual(self.server("XPC-PATH-CHECK", imp, is_apple=False, platform_binary=False), "high")
        self.assertEqual(self.server("XPC-PATH-CHECK", dict(imp, dynamic_code=["_SecCodeCopyGuestWithAttributes"])), "low")
        self.assertEqual(self.server("XPC-PATH-CHECK", imp, path_check_calls="together"), "medium")
        self.assertEqual(self.server("XPC-PATH-CHECK", imp, path_check_calls="apart"), "low")
        self.assertEqual(self.server("XPC-PATH-CHECK", {"static_code": imp["static_code"],
                                                        "client_pid": ["_xpc_connection_get_pid"]}), "low")
        self.assertIsNone(self.server("XPC-PATH-CHECK", {"static_code": imp["static_code"]}))
        self.assertIsNone(self.ev("XPC-PATH-CHECK", imports=dict(imp, xpc_server=["_xpc_main"])))  # not reachable

    def test_client_check_of_apple_servers(self):
        def sev(selectors=(), imports=(), **facts):
            return self.server("XPC-CLIENT-CHECK", dict({"xpc_pid_check": ["_xpc_connection_get_pid"]}, **dict(imports)),
                               xpc_selectors=list(selectors), **facts)
        path = ["copyItemAtPath:withReply:"]
        self.assertEqual(sev(path), "medium")
        self.assertEqual(sev(["statusWithReply:"]), "low")
        self.assertEqual(sev(), "low")  # plain C that reads the PID, probably to log it
        self.assertEqual(sev(imports={"message_string": ["x"]}, location_keys=["path"]), "medium")
        self.assertEqual(sev(["runWithReply:"], {"message_string": ["x"]}, location_keys=["path"],
                             entitlement_checks=["x"]), "low")
        self.assertEqual(self.server("XPC-CLIENT-CHECK"), "medium")  # plain C with no sign of a check
        self.assertEqual(sev(path, entitlement_checks=["_xpc_connection_has_entitlement"]), "low")
        for imp in ({"authorization": ["_AuthorizationCopyRights", "_AuthorizationCreateFromExternalForm"]},
                    {"self_sandbox": ["_sandbox_init"]}, {"client_user": ["x"], "own_user": ["_geteuid"]}):
            self.assertEqual(sev(path, imp), "low", imp)
        self.assertEqual(sev(path, {"authorization": ["_AuthorizationCopyRights"]}), "medium")
        # a vendor's helper keeps its severity: a check that exists is often the bug
        self.assertEqual(sev(path, {"self_sandbox": ["x"]}, is_apple=False, platform_binary=False), "critical")

    def test_weak_requirement(self):
        pinned = 'anchor apple generic and identifier "com.x" and certificate leaf[subject.OU] = "T"'
        for reqs, sev in ((["anchor apple"], "medium"), (["anchor apple generic"], "high"),
                          (["anchor apple", pinned], "low"), ([pinned], None)):
            self.assertEqual(self.server("XPC-WEAK-REQUIREMENT", {"dynamic_code": ["_SecCodeCopyGuestWithAttributes"]},
                                         requirement_strings=reqs), sev)
            if sev:
                self.assertEqual(self.server("XPC-WEAK-REQUIREMENT", {"dynamic_code": ["x"]}, requirement_strings=reqs,
                                             requirement_calls="apart"), "low")
            # nothing applies it to a client: it checks files
            self.assertIsNone(self.server("XPC-WEAK-REQUIREMENT", {"static_code": ["_SecStaticCodeCreateWithPath"]},
                                          requirement_strings=reqs))

    def test_token_race(self):
        imp = {"conn_audit_token": ["_xpc_connection_get_audit_token"], "async_dispatch": ["_dispatch_async"]}
        self.assertEqual(self.server("XPC-TOKEN-RACE", imp), "low")
        self.assertIsNone(self.server("XPC-TOKEN-RACE", dict(imp, msg_audit_token=["_xpc_dictionary_get_audit_token"])))

    def test_unsafe_decode(self):
        self.assertEqual(self.server("XPC-UNSAFE-DECODE", objc_markers=["unarchiveObjectWithData:"]), "medium")
        self.assertEqual(self.server("XPC-UNSAFE-DECODE", objc_markers=["allowEvaluation", "valueForEntitlement:"]), "low")
        self.assertIsNone(self.server("XPC-UNSAFE-DECODE"))

    def test_mount_race(self):
        both = {"mount": ["_mount"], "sandbox_check": ["_sandbox_check"]}
        self.assertEqual(self.server("IPC-MOUNT-RACE", both, checks_mount=True), "medium")
        self.assertEqual(self.server("IPC-MOUNT-RACE", both), "low")  # the check is about something else
        self.assertEqual(self.server("IPC-MOUNT-RACE", {"mount": ["_mount"]}), "low")
        self.assertIsNone(self.server("IPC-MOUNT-RACE", {"path_move": ["_rename"]}))

    def test_plugin_dir(self):
        kw = dict(entitlements=dict(self.FDA, **{"com.apple.security.cs.disable-library-validation": True}),
                  imports={"dlopen": ["_dlopen"]})
        self.assertEqual(self.ev("INJ-PLUGIN-DIR", plugin_strings=["iLifeMediaBrowser/Plug-Ins"], **kw), "high")
        self.assertEqual(self.ev("INJ-PLUGIN-DIR", plugin_strings=["LoginPlugins"], **kw), "low")  # where is it?
        self.assertIsNone(self.ev("INJ-PLUGIN-DIR", plugin_strings=["/System/Library/Plug-Ins"], **kw))
        self.assertEqual(self.ev("INJ-PLUGIN-DIR", plugin_strings=["/Library/Audio/Plug-Ins/HAL"], **kw), "medium")
        self.assertIsNone(self.ev("INJ-PLUGIN-DIR", plugin_strings=["A/Plug-Ins"], imports=kw["imports"],
                                  entitlements=self.FDA))  # library validation on

    def test_saved_state(self):
        kw = dict(is_bundle_main=True, bundle="/Applications/A.app", imports={"appkit_main": ["_NSApplicationMain"]},
                  entitlements=self.FDA)
        self.assertEqual(self.ev("INJ-SAVED-STATE", sdk="12.3.0", **kw), "medium")
        self.assertIsNone(self.ev("INJ-SAVED-STATE", sdk="14.0.0", **kw))
        self.assertIsNone(self.ev("INJ-SAVED-STATE", sdk="", **kw))
        self.assertIsNone(self.ev("INJ-SAVED-STATE", sdk="12.3.0",
                                  objc_markers=["applicationSupportsSecureRestorableState:"], **kw))

    def test_env_path(self):
        kw = dict(env_strings=["DUMP_FILE"], imports={"env_read": ["_getenv"]}, entitlements=self.FDA)
        self.assertEqual(self.ev("ENV-PATH-CONTROL", **kw), "low")  # the read was not seen
        self.assertIsNone(self.ev("ENV-PATH-CONTROL", env_uses={"DUMP_FILE": "other"}, **kw))
        self.assertEqual(self.ev("ENV-PATH-CONTROL", env_uses={"DUMP_FILE": "relayed"}, **kw), "low")
        self.assertIsNone(self.ev("ENV-PATH-CONTROL", **dict(kw, env_strings=["DARWIN_CACHE_DIR"])))
        dyld = dict(kw, env_strings=["DYLD_ROOT_PATH"], env_uses={"DYLD_ROOT_PATH": "read"})
        self.assertEqual(self.ev("ENV-PATH-CONTROL", **dyld), "low")
        kw["env_uses"] = {"DUMP_FILE": "read"}
        self.assertEqual(self.ev("ENV-PATH-CONTROL", **kw), "medium")
        self.assertEqual(self.ev("ENV-PATH-CONTROL", suid=True, uid=0, **dict(kw, entitlements={})), "high")
        self.assertIsNone(self.ev("ENV-PATH-CONTROL", is_daemon=True, **kw))
        self.assertIsNone(self.ev("ENV-PATH-CONTROL", **dict(kw, entitlements={})))

    def test_entitled_tool(self):
        kw = dict(entitlements={"com.apple.system-task-ports.read": True}, imports={"arg_parsing": ["_getopt"]})
        self.assertEqual(self.ev("ENT-CLI-DEPUTY", **kw), "medium")  # gcore on macOS 15.0
        self.assertEqual(self.ev("ENT-CLI-DEPUTY", asks_root=True, **kw), "low")
        self.assertEqual(self.ev("ENT-CLI-DEPUTY", path_strings=["/dev/disk", "/dev/null"], **kw), "low")
        self.assertEqual(self.ev("ENT-CLI-DEPUTY", path_strings=["/dev/disk", "/cores/x"], **kw), "medium")
        self.assertEqual(self.ev("ENT-CLI-DEPUTY", path_strings=["/dev/null"], **kw), "medium")
        self.assertIsNone(self.ev("ENT-CLI-DEPUTY", launch_constraints={"parent": {"x": 1}}, **kw))
        self.assertIsNone(self.ev("ENT-CLI-DEPUTY", launchd_jobs=[{"label": "x"}], **kw))

    def test_sip_root_input(self):
        kw = dict(entitlements={"com.apple.rootless.install.heritable": True},
                  imports={"process_spawn": ["_posix_spawn"]})
        self.assertEqual(self.ev("SIP-ROOT-INPUT", path_strings=["/Library/Filesystems"], **kw), "medium")
        self.assertEqual(self.ev("SIP-ROOT-INPUT", path_strings=["/Library/Filesystems"], **dict(kw, imports={
            "process_spawn": ["x"], "xpc_server": ["x"], "client_entitlement": ["x"]})), "low")
        self.assertIsNone(self.ev("SIP-ROOT-INPUT", path_strings=["/System/x", "/Library/Apple/y"], **kw))

    def test_quarantine_loss(self):
        kw = dict(is_bundle_main=True, bundle="/Applications/Unzip.app", is_apple=False,
                  bundle_info={"document_types": ["public.zip-archive"]})
        imp = {"unarchive": ["_archive_read_extract2"]}
        self.assertEqual(self.ev("GK-QUARANTINE-LOSS", imports=imp, **kw), "medium")
        self.assertIsNone(self.ev("GK-QUARANTINE-LOSS", imports=imp, mentions_quarantine=True, **kw))
        self.assertIsNone(self.ev("GK-QUARANTINE-LOSS", imports=imp,
                                  entitlements={"com.apple.security.app-sandbox": True}, **kw))

    def test_signs_of_a_client_check_lower_the_lead(self):
        def reach(svc=(), **facts):
            return self.ev("XPC-SANDBOX-REACH", is_bundle_main=True, entitlements=self.FDA,
                           bundle="/System/Library/Frameworks/K.framework/XPCServices/S.xpc",
                           bundle_info={"xpc_service": dict({"service_type": "Application"}, **dict(svc))},
                           **dict({"imports": {"xpc_server": ["_xpc_main"]}}, **facts))
        self.assertEqual(reach(), "high")
        self.assertEqual(reach({"allowed_clients": ["com.x"]}), "medium")
        self.assertEqual(reach(entitlement_checks=["connectionIsEntitled:"]), "medium")
        self.assertEqual(reach(imports={"xpc_server": ["_xpc_main"], "view_service": ["x"]}), "medium")
        self.assertEqual(reach(imports={"xpc_server": ["_xpc_main"], "self_sandbox": ["_sandbox_init"]}), "low")
        self.assertIsNone(reach(entitlement_checks=["AuditTokenTaskHasEntitlement"]))
        # a sandbox check may guard one method and not the rest
        self.assertEqual(reach(imports={"xpc_server": ["_xpc_main"], "sandbox_check": ["_sandbox_check"]}), "high")
        # only the services of the framework itself are registered for every app
        self.assertIsNone(self.ev("XPC-SANDBOX-REACH", is_bundle_main=True, entitlements=self.FDA,
                                  bundle="/System/Library/Frameworks/K.framework/A.bundle/Contents/XPCServices/S.xpc",
                                  bundle_info={"xpc_service": {"service_type": "Application"}},
                                  imports={"xpc_server": ["_xpc_main"]}))

    def test_names_of_entitlement_checks(self):
        yes = ["_DEUtilsValidateConnection", "_xpc_connection_has_entitlement", "canAccessLocations:forReading:error:",
               "_OBJC_CLASS_$_PLAssetsdServicePermissions", "cuValueForEntitlementNoCache:", "hasEntitlement:", "isEntitled", "connectionHasRequiredEntitlement:", "entitlementForConnection:"]
        for n in yes:
            self.assertTrue(macho.ENTITLEMENT_CHECK_RE.search(n), n)
        for n in ("entitlements", "setEntitlements:", "isEntitledToUseX", "entitlementsDictionary"):
            self.assertFalse(macho.ENTITLEMENT_CHECK_RE.search(n), n)

    def test_a_program_behind_a_symlink_is_analysed_once(self):
        root = os.path.realpath(tempfile.mkdtemp(prefix="mhe_dup_"))
        try:
            fakesys.build(root)
            os.symlink("libexec", os.path.join(root, "usr/alias"))
            jobs = "/Applications/Tunnel.app/Contents/Library/LaunchDaemons/"  # a job inside an app: second pass
            for i, program in enumerate(("/usr/alias/tccdeputyd", "/usr/alias/tccdeputyd", "/usr/libexec/tccdeputyd")):
                fakesys.plist(root, jobs + "j%d.plist" % i, {"Label": "j%d" % i, "ProgramArguments": [program]})
            crypt = os.path.join(root, "System/Volumes/Preboot/Cryptexes/App/usr/libexec")  # as Safari is stored
            os.makedirs(crypt)
            shutil.copy(os.path.join(root, "usr/libexec/tccdeputyd"), os.path.join(crypt, "webd"))
            os.makedirs(os.path.join(root, "System/Cryptexes"), exist_ok=True)
            os.symlink("../Volumes/Preboot/Cryptexes/App", os.path.join(root, "System/Cryptexes/App"))
            out = os.path.join(root, "x.db")
            scan(ScanOptions(roots=["/"], sysroot=root, output=out, quiet=True, jobs=1))
            con = db.connect(out)
            n = con.execute("SELECT count(*) FROM binaries WHERE path LIKE '%tccdeputyd'").fetchone()[0]
            web = [r[0] for r in con.execute("SELECT path FROM binaries WHERE path LIKE '%webd'")]
            con.close()
            self.assertEqual(n, 1)
            self.assertEqual(len(web), 1, web)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_spawn_constraint(self):
        pinned = system._pinned_by
        self.assertEqual(pinned({"team-identifier": "T", "signing-identifier": "x"}), "team-identifier")
        self.assertEqual(pinned({"$and-array": [["$and", {"cdhash": "00"}], ["$or", {}]]}), "cdhash")
        self.assertEqual(pinned({"$or": {"team-identifier": "T", "signing-identifier": "x"}}), "")
        self.assertEqual(pinned(None), "")

    CALLS = """
        #define NEW __attribute__((noinline))
        char *getenv(const char *); int setenv(const char *, const char *, int); int puts(const char *);
        int proc_pidpath(int, void *, unsigned); int SecStaticCodeCreateWithPath(void *, int, void *);
        NEW char *lookup(const char *n) { char *v = getenv(n); puts(v); return v + 1; }
        NEW int path(int pid, char *b) { return proc_pidpath(pid, b, 1024) + 1; }
        NEW int %s(int pid) { char b[1024]; int n = path(pid, b); return n + %s; }
        NEW int other(char *p) { return SecStaticCodeCreateWithPath(p, 0, p) + 1; }
        int main(int n, char **v) {
            puts(getenv("DIRECT_PATH")); lookup("HELPER_DIR"); setenv("GIVEN_FILE", "x", 1); puts("PRINTED_LOG");
            puts(getenv("PASSED_ROOT")); setenv("PASSED_ROOT", v[1], 1);
            v[0] = "STORED_ROOT"; return check(n) + other(v[1]);
        }
    """

    def test_compiled_calls(self):
        build = CodeScanTest.compiled
        s = build(self, self.CALLS % ("check", "SecStaticCodeCreateWithPath(b, 0, b)"), ".c", whole=True)
        self.assertEqual(s.env_uses, {"DIRECT_PATH": "read", "HELPER_DIR": "read", "GIVEN_FILE": "other",
                                      "PRINTED_LOG": "other", "PASSED_ROOT": "relayed", "STORED_ROOT": "unknown"})
        self.assertEqual(s.path_check_calls, "together")
        self.assertEqual(build(self, self.CALLS % ("check", "1"), ".c", whole=True).path_check_calls, "apart")

    def test_strings_are_read_from_the_binary(self):
        s = macho.parse_bytes(mb.build(cstrings=[
            "DUMP_FILE", "NOT_A_THING", "bundlePath", "/usr/path", "xDUMP_DIR", "iLife/Plug-Ins", 'anchor apple and identifier "a"',
            "com.apple.quarantine", "Error: cannot load Plug-In a/b", "you must be root to run this"])).preferred
        self.assertTrue(s.asks_root)
        self.assertEqual(s.location_keys, ["bundlePath"])
        for text, yes in (("tool: must be root", True), ("tool must be run as root", True),
                          ("tool diagnose must run as root", False)):
            self.assertEqual(macho._asks_root(b"a\0" + text.encode() + b"\0"), yes, text)
        for text, yes in (("LoginPlugins", True), ("/Library/Audio/Plug-Ins/HAL", True), ("loadPlugIns", False),
                          ("Loading Plug-Ins", False)):
            self.assertEqual(bool(macho.PLUGIN_DIR_RE.fullmatch(text)), yes, text)
        self.assertEqual(s.env_strings, ["DUMP_FILE"])
        self.assertEqual(s.plugin_strings, ["iLife/Plug-Ins"])
        self.assertEqual(s.requirement_strings, ['anchor apple and identifier "a"'])
        self.assertTrue(s.mentions_quarantine)

    def test_catalogue_is_consistent(self):
        known = {r["id"] for r in rules.rules_catalog()}
        commands = {"sipgraph", "watch", "pkg", "fstrace", "diff"}
        for m in precedents.METHODS:
            self.assertFalse(set(m.rules) - known - commands, m.id)
            self.assertTrue(all(c.url.startswith("https://") for c in m.cases), m.id)
        with open(os.path.join(os.path.dirname(HERE), "docs", "METHODOLOGY.md"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), precedents.markdown(), "run: ./mhe methods --md > docs/METHODOLOGY.md")
        # every rule of patterns.py names the bugs it comes from
        for rid, _d, fn in rules.RULES:
            if fn.__module__ == patterns.__name__:
                self.assertTrue(precedents.urls_for(rid), rid)
                self.assertIn(rid, set(correlate.DOORS) | correlate.CONTEXT_RULES)


def make_pkg(path, scripts, certs=(), gz=True, style="x-gzip", info=None):
    """A flat package with one component, as pkgbuild writes it."""
    import base64
    import gzip
    import struct
    import zlib

    def odc(name, data):
        return (b"070707" + b"0" * 6 * 2 + b"100755" + b"0" * 6 * 4 + b"0" * 11 + b"%06o%011o" % (len(name) + 1, len(data))
                + name.encode() + b"\0" + data)
    cpio = b"".join(odc("./" + n, d) for n, d in scripts.items()) + odc("TRAILER!!!", b"")
    blob = gzip.compress(cpio) if gz else cpio
    info = (bz2.compress if style == "x-bzip2" else zlib.compress)(
        info or b'<pkg-info identifier="com.x.pkg" version="1" auth="root"/>')
    x509 = "".join("<X509Certificate>%s</X509Certificate>" % base64.b64encode(mb.fake_cms([c])).decode() for c in certs)
    toc = ('<xar><toc><signature style="RSA"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>%s</X509Data>'
           '</KeyInfo></signature><file id="1"><name>x.pkg</name><type>directory</type>'
           '<file id="2"><name>PackageInfo</name><type>file</type><data><offset>0</offset><length>%d</length>'
           '<encoding style="application/%s"/></data></file>'
           '<file id="3"><name>Scripts</name><type>file</type><data><offset>%d</offset><length>%d</length>'
           '<encoding style="application/octet-stream"/></data></file></file></toc></xar>'
           % (x509, len(info), style, len(info), len(blob))).encode()
    z = zlib.compress(toc)
    with open(path, "wb") as fh:
        fh.write(b"xar!" + struct.pack(">HHQQI", 28, 1, len(z), len(toc), 1) + z + info + blob)


class PkgScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mhe_pkg_")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def kinds(self, text, **kw):
        return {(i["kind"], i["severity"]) for i in pkgscan.lint(text, **kw)}

    def test_flat_package(self):
        for gz in (True, False):
            p = os.path.join(self.tmp, "a.pkg")
            make_pkg(p, {"postinstall": b'#!/bin/sh\nps aux > /tmp/ps.txt\nsudo -u $USER /usr/bin/true\n',
                         "tool": b"\xcf\xfa\xed\xfe" + b"\0" * 60},
                     ["Software Update", "Apple Software Update Certification Authority", "Apple Root CA"], gz)
            r = pkgscan.read(p)
            self.assertEqual(r.warnings, [])
            self.assertTrue(r.apple_signed)
            self.assertEqual(r.components[0]["identifier"], "com.x.pkg")
            self.assertEqual([(i["kind"], i["severity"], i["line"]) for i in r.issues],
                             [("tmp-path", "high", 2), ("environment", "high", 3)])
            self.assertEqual(r.binaries, ["com.x.pkg/tool"])

    def test_compression_of_the_entries(self):
        p = os.path.join(self.tmp, "a.pkg")
        make_pkg(p, {}, style="x-bzip2")
        r = pkgscan.read(p)
        self.assertEqual((r.warnings, r.components[0]["identifier"]), ([], "com.x.pkg"))
        make_pkg(p, {}, style="x-lzma")
        self.assertIn("unknown compression", pkgscan.read(p).warnings[0])
        self.assertEqual(pkgscan._bunzip(bz2.compress(b"a" * 50), 50), b"a" * 50)
        for data in (bz2.compress(b"a" * 51), bz2.compress(b"a" * 50)[:-4]):
            with self.assertRaises(pkgscan.PkgError):
                pkgscan._bunzip(data, 50)

    def test_which_scripts_keep_the_sip_right(self):
        res = os.path.join(self.tmp, "Resources")
        os.makedirs(res)
        self.assertIsNone(pkgscan.load_sip_rules(res))
        rule = {"ComponentPackageIdentifiersRegex": ["^com\\.x\\..*$"], "ScriptTypes": ["preinstall", "postinstall"]}
        for name, value in (("Tries", {"DropSIP": ["com.old."]}), ("Actions", [
                dict(rule, DropSIP=True, RelativePath="%@_actions/alert", RelativePathTransformation=True),
                dict(rule, DropSIP=False, PerformMutation="M", RelativePath="changed"),
                dict(rule, Skip=True, RelativePath="skipped")])):
            with open(os.path.join(res, "InstallScript%s.plist" % name), "wb") as fh:
                plistlib.dump(value, fh)
        known = pkgscan.load_sip_rules(res)
        p, apple = os.path.join(self.tmp, "a.pkg"), ["Software Update", "Apple Root CA"]

        def answers(files, info=None, rules=known, certs=apple):
            make_pkg(p, dict({"preinstall": b"#!/bin/sh\n", "postinstall": b"#!/bin/sh\n"},
                             **{f: b"\xcf\xfa\xed\xfe" for f in files}), certs, info=info)
            got = pkgscan.read(p, rules).keeps_sip
            return [got.get("%s/%s" % (i, s), "").split(" ")[0] for s in ("preinstall", "postinstall")
                    for i in ("com.old.a" if info and b"com.old" in info else "com.x.pkg",)]
        self.assertEqual(answers([]), ["yes", "yes"])
        self.assertEqual(answers(["preinstall_actions/alert"]), ["no", "yes"])  # decided for each script
        self.assertEqual(answers(["changed"]), ["yes", "yes"])                  # rewritten, but keeps the right
        self.assertEqual(answers(["skipped"]), ["no", "no"])
        self.assertEqual(answers([], b'<pkg-info identifier="com.old.a"/>'), ["no", "no"])
        self.assertEqual(answers([], b'<pkg-info identifier="com.x.pkg"><scripts prohibitSystemIntegrityProtection="true"/>'
                                     b'</pkg-info>'), ["no", "no"])
        # PackageInfo may name the script, and then the element says the phase
        make_pkg(p, {"go": b"echo > /tmp/x\n", "postinstall_actions/alert": b"\xcf\xfa\xed\xfe"}, apple,
                 info=b'<pkg-info identifier="com.x.pkg"><scripts><postinstall file="./go"/></scripts></pkg-info>')
        r = pkgscan.read(p, known)
        self.assertEqual({k: v[:2] for k, v in r.keeps_sip.items()}, {"com.x.pkg/go": "no"})
        self.assertTrue(r.issues[0]["entry"])
        self.assertEqual(answers([], rules=None), ["unknown", "unknown"])
        self.assertEqual(answers([], certs=["Developer ID Installer: X (T)"]), ["", ""])  # never had it

    def test_developer_id_is_not_apple(self):
        p = os.path.join(self.tmp, "b.pkg")
        make_pkg(p, {}, ["Developer ID Installer: X (T)", "Developer ID Certification Authority", "Apple Root CA"])
        self.assertFalse(pkgscan.read(p).apple_signed)

    def test_known_mistakes(self):
        self.assertIn(("target-volume", "high"), self.kinds('"$3/usr/bin/tool" --x'))
        self.assertIn(("tmp-path", "high"), self.kinds("/bin/sh /tmp/run.sh"))
        self.assertIn(("app-bundle", "medium"), self.kinds('"/Applications/A B.app/Contents/MacOS/x" install'))
        self.assertIn(("sip-change", "medium"), self.kinds("/usr/bin/chflags -h norestricted $x"))
        self.assertIn(("world-writable", "medium"), self.kinds("chmod -R 777 /Library/X"))

    def test_harmless_lines(self):
        for line in ("# rm /tmp/x", "T=$(mktemp /tmp/x.XXXXXX)", "USER=$(stat -f %Su /dev/console)\nsudo -u $USER ls",
                     "chmod 755 /x", 'cp "$3/a" "$3/b"', ". /etc/rc.common"):
            self.assertEqual(self.kinds(line), set(), line)
        self.assertEqual(self.kinds("sudo -u $USER ls", installer=False), set())

    def test_hostile_files_are_reported_not_raised(self):
        import struct
        import zlib
        bomb = zlib.compress(b"<!DOCTYPE x [<!ENTITY a 'b'>]><xar><toc/></xar>")
        for i, data in enumerate((b"", b"PK\x03\x04" + b"\0" * 60, b"xar!" + b"\xff" * 40,
                                  b"xar!" + struct.pack(">HHQQI", 28, 1, len(bomb), 60, 1) + bomb)):
            p = os.path.join(self.tmp, "%d.pkg" % i)
            with open(p, "wb") as fh:
                fh.write(data)
            self.assertTrue(pkgscan.read(p).warnings, i)

    def test_expanded_folder_and_cli(self):
        d = os.path.join(self.tmp, "x", "c.pkg", "Scripts")
        os.makedirs(d)
        with open(os.path.join(d, "preinstall"), "w") as fh:
            fh.write("#!/bin/zsh\ncp a /tmp/fixed\n")
        make_pkg(os.path.join(self.tmp, "x", "d.pkg"), {"preinstall": b"#!/bin/zsh\ncp a /tmp/fixed\n"})
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["pkg", self.tmp]), 0)
        self.assertIn("2 package(s), 2 script(s), 2 issue(s)", out.getvalue())
        self.assertEqual(out.getvalue().count("cp a /tmp/fixed"), 1)  # repeated script shown once


class TargetFlagTest(unittest.TestCase):
    CLEAN = {"user": "default", "system": "default"}

    def test_parse(self):
        self.assertEqual(flags.parse_tcc_flag("User: default\nSystem: modified\n"),
                         {"user": "default", "system": "modified"})
        self.assertEqual(flags.parse_tcc_flag("tccutil: Usage: tccutil reset SERVICE"), {})

    def test_only_an_unexplained_change_is_proof(self):
        user, system_db = dict(self.CLEAN, user="modified"), dict(self.CLEAN, system="modified")
        self.assertEqual(flags.judge(self.CLEAN, user, False, True)["proven"], ["user"])
        self.assertEqual(flags.judge(self.CLEAN, user, True, True)["proven"], [])    # the terminal could already do it
        self.assertEqual(flags.judge(self.CLEAN, system_db, True, True)["proven"], ["system"])  # SIP protects this one
        self.assertEqual(flags.judge(self.CLEAN, system_db, False, False)["proven"], [])
        self.assertEqual(flags.judge(user, user, False, True)["proven"], [])         # it was modified before the test
        self.assertEqual(flags.judge(self.CLEAN, self.CLEAN, False, True)["proven"], [])

    def test_poc_runs_between_two_checks(self):
        with tempfile.TemporaryDirectory() as d:
            mark = os.path.join(d, "done")
            check = lambda: dict(self.CLEAN, system="modified") if os.path.exists(mark) else dict(self.CLEAN)  # noqa: E731
            with mock.patch.object(flags, "has_full_disk_access", return_value=False), \
                    mock.patch.object(flags, "sip_enabled", return_value=True):
                res = flags.run_poc("touch '%s'; echo hello" % mark, check=check)
                self.assertEqual((res["proven"], res["exit"], res["output"]), (["system"], 0, "hello\n"))
                res = flags.run_poc("true", settle=0, check=lambda: dict(self.CLEAN))
                self.assertEqual(res["proven"], [])
                # without the flag nothing is run
                self.assertFalse(flags.run_poc("touch '%s2'" % mark, check=dict)["ran"])
                self.assertFalse(os.path.exists(mark + "2"))

    def test_crash_report(self):
        value, address = 0x1122334455667788, 0x0000AABBCCDDEEF0
        t = {"value": value, "address": address}

        def crash(x3=0, far=0, pc=0x1000):
            state = {"x": [{"value": 0}] * 3 + [{"value": x3}], "pc": {"value": pc}, "far": {"value": far},
                     "flavor": "ARM_THREAD_STATE64"}
            body = {"procPath": "/usr/libexec/x", "faultingThread": 1, "threads": [{}, {"threadState": state}]}
            with tempfile.NamedTemporaryFile("w", suffix=".ips", delete=False) as fh:
                fh.write('{"app_name":"x"}\n' + json.dumps(body, indent=1))
            self.addCleanup(os.unlink, fh.name)
            return flags.crash_level(flags.read_crash(fh.name)["registers"], t)["level"]
        self.assertEqual(crash(), "none")
        self.assertEqual(crash(x3=value), "register")
        self.assertEqual(crash(x3=value & 0xFFFFFFFFFFFF), "partial")
        self.assertEqual(crash(x3=value & 0xFFFFFFFF), "none")
        self.assertEqual(crash(far=address), "access")
        self.assertEqual(crash(far=value), "none")
        self.assertEqual(crash(pc=address), "code")

    def test_every_bucket_has_a_reward(self):
        self.assertEqual(set(bounty.REWARDS), set(knowledge.BOUNTY))
        self.assertIn("$5,000", bounty.label({"bounty": knowledge.BOUNTY["tcc"]})["reward"])
        self.assertIsNone(bounty.label({"bounty": ""}))


class GatekeeperBenchTest(unittest.TestCase):
    """The logic with a fake unarchiver and fake marks; CI on macOS runs the real thing."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.dir = os.path.join(self.tmp, "bench")
        self.cases = ["zip", "zip-in-zip", "zip-no-folders", "zip-link", "zip-no-plist", "tar-gz-in-zip"]
        self.manifest = gkbench.build(self.dir, self.cases)
        self.marked = set()

    def marks(self, path):
        return [gkbench.QUARANTINE] if path in self.marked else []

    def opener(self, keep):
        def fn(path, timeout=0):
            folder = os.path.dirname(path)
            before = set(gkbench._tree(folder))
            shutil.unpack_archive(path, folder)
            if keep and path in self.marked:
                self.marked |= {os.path.join(folder, r) for r in set(gkbench._tree(folder)) - before if keep(r)}
            return {"folder": folder, "volume": False}
        return fn

    def run_bench(self, keep, launcher=None):
        self.marked.clear()
        with mock.patch.object(gkbench, "open_like_user", self.opener(keep)):
            res = gkbench.run(self.dir, bool(launcher), marker_fn=self.marked.add, marks=self.marks, launcher=launcher)
        return res, {r["case"]: r["verdict"] for r in res["results"]}

    def test_marks(self):
        res, got = self.run_bench(lambda rel: True)
        self.assertTrue(res["controls"]["marks_ok"])
        self.assertEqual(got, {c: "ok" for c in self.cases})
        res2, got = self.run_bench(lambda rel: not rel.endswith("MHE-zip.app"))
        self.assertEqual(got, dict({c: "ok" for c in self.cases}, zip="lead"))
        self.assertEqual(gkbench.compare(res, res2), ["zip: kept/ok -> partial/lead"])
        # the inner archive loses the mark, and so does what comes out of it
        _, got = self.run_bench(lambda rel: not rel.endswith((".zip", ".gz")))
        self.assertEqual(sorted(c for c, v in got.items() if v == "lead"), ["tar-gz-in-zip", "zip-in-zip"])

    def test_launch_needs_working_controls(self):
        good = lambda app, marker: app not in self.marked  # noqa: E731
        res, got = self.run_bench(lambda rel: True, good)
        self.assertEqual(set(got.values()), {"ok"})
        out = io.StringIO()
        with redirect_stdout(out):
            cli.print_bench(res)
        self.assertIn("controls passed", out.getvalue())
        _, got = self.run_bench(None, good)
        self.assertEqual(set(got.values()), {"bypass"})
        for broken in (lambda app, marker: True, lambda app, marker: False):  # Gatekeeper off, or no app can start
            res, got = self.run_bench(lambda rel: True, broken)
            self.assertEqual(set(got.values()), {"invalid"})
            out = io.StringIO()
            with redirect_stdout(out):
                cli.print_bench(res)
            self.assertNotIn("controls passed", out.getvalue())

    def test_launches_stop_working_halfway(self):
        opened = []

        def launcher(app, marker):
            opened.append(app)
            return app not in self.marked and len(opened) < 3
        _, got = self.run_bench(lambda rel: True, launcher)
        self.assertEqual(set(got.values()), {"invalid"})

    def test_app_only_writes_its_marker(self):
        marker = os.path.join(self.tmp, "it's a marker")
        app = gkbench.make_app(self.tmp, "x", marker)
        subprocess.run([os.path.join(app, "Contents", "MacOS", "run")], check=True)
        self.assertTrue(os.path.exists(marker))

    def test_build_never_empties_a_foreign_folder(self):
        other = os.path.join(self.tmp, "other")
        os.makedirs(other)
        open(os.path.join(other, "keep"), "w").close()
        with self.assertRaises(ValueError):
            gkbench.build(other)
        self.assertEqual(os.listdir(other), ["keep"])
        gkbench.build(self.dir, ["zip"])  # its own folder is rebuilt
        self.assertEqual(list(gkbench.load(self.dir)["cases"]), ["zip"])

    def test_handler_command(self):
        res = gkbench.run(self.dir, handler="unzip -q {in} -d {out}" if shutil.which("unzip") else
                          "python3 -m zipfile -e {in} {out}", cases=["zip"], marker_fn=self.marked.add, marks=self.marks)
        self.assertEqual([r["verdict"] for r in res["results"]], ["lead"])


class SandboxReachTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.con = db.init(os.path.join(self.tmp, "x.db"))
        self.addCleanup(self.con.close)

    def serve(self, name, disabled=0, **facts):
        f = dict({"path": "/usr/libexec/" + name, "is_apple": True, "run_as_root": True, "entitlements": {},
                  "imports": {"xpc_server": ["_xpc_main"]}, "xpc_selectors": ["copyItemAtPath:withReply:"]}, **facts)
        bid = db.insert_binary(self.con, f, [])
        job = self.con.execute("INSERT INTO launchd_jobs(label, program, disabled) VALUES (?,?,?)",
                               (name, f["path"], disabled)).lastrowid
        self.con.execute("INSERT INTO mach_services VALUES (?,?,?,?,?)", ("com.x." + name, job, bid, "daemon", "root"))

    def test_answers_are_checked(self):
        text = "p\t10\t%d\nn\tcom.a\t0\nn\tcom.b\t1\nn\tcom.c\t-1\nn\t" + reach.NOBODY + "\t%d\n"
        self.assertEqual(reach.allowed(reach.parse(text % (1, 1)), "x"), ["com.a"])
        for bad in ((0, 1), (1, 0), (-1, 1)):  # no sandbox, a sandbox that allows everything, an error
            with self.assertRaises(reach.ReachError):
                reach.allowed(reach.parse(text % bad), "x")

    def test_rank_and_store(self):
        self.serve("open")
        self.serve("checked", imports={"xpc_server": ["_xpc_main"],
                                       "client_entitlement": ["_xpc_connection_copy_entitlement_value"]})
        self.serve("asks", imports={"xpc_server": ["_xpc_main"], "sandbox_check": ["_sandbox_check"]})
        self.serve("nopath", xpc_selectors=["statusWithReply:"])
        self.serve("boxed", run_as_root=False)
        self.serve("off", disabled=1)
        self.serve("unreachable")
        names = ["com.x." + n for n in ("open", "checked", "asks", "nopath", "boxed", "off")]
        got = {reach.BASE: names[1:], reach.PUBLIC: names}
        ranked = reach.rank(self.con, got, {"/usr/libexec/boxed": True})
        sev = {os.path.basename(p["path"]): p["severity"] for p in ranked["programs"]}
        self.assertEqual(sev, {"open": "medium", "checked": "low", "asks": "low", "nopath": "info", "boxed": "info",
                               "off": "low"})
        self.assertEqual(ranked["programs"][0]["services"], {"com.x.open": reach.PUBLIC})
        self.assertEqual(reach.store(self.con, got, ranked), 1)
        self.con.execute("UPDATE findings SET status='false-positive', notes='read'")
        self.assertEqual(reach.store(self.con, got, ranked), 1)  # replaced, and the triage survives
        rows = [tuple(r) for r in self.con.execute("SELECT rule, path, status, notes FROM findings")]
        self.assertEqual(rows, [(reach.RULE, "/usr/libexec/open", "false-positive", "read")])
        # the answers for one process do not touch the findings
        reach.store(self.con, {"pid 5": ["com.x.open"]}, reach.rank(self.con, {"pid 5": ["com.x.open"]}))
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1)

    def test_inputs(self):
        def inputs(**imports):
            return reach.judge({"imports": imports, "run_as_root": True, "location_keys": ["url"]})["inputs"]
        self.assertEqual(inputs(message_string=["x"]), [])  # only launchd events
        self.assertEqual(len(inputs(message_string=["x"], own_listener=["_xpc_main"])), 1)
        self.assertEqual(len(inputs(message_port=["_CFMessagePortCreateLocal"])), 1)

    def test_names_that_only_look_right(self):
        for name in ("_invalidateConnection", "_validateConnectionInterval:", "_predicateForEntitlementIdentifier:",
                     "_validateConnectionLatency:", "_propertySettersForPassEntitlement"):
            self.assertIsNone(macho.ENTITLEMENT_CHECK_RE.search(name), name)
        for name in ("_validateConnection:", "valueForEntitlement:", "hasEntitlement:"):
            self.assertIsNotNone(macho.ENTITLEMENT_CHECK_RE.search(name), name)
        for name in (b"__Apple_FindProxyForURL", b"IsDirectory", b"_SECURITY_MESSAGES_PATH"):
            self.assertIsNotNone(macho.NO_LOCATION_RE.fullmatch(name), name)
        for name in (b"bundlePath", b"itemURL", b"PATH", b"BUNDLE_PATH"):
            self.assertIsNone(macho.NO_LOCATION_RE.fullmatch(name), name)
        for text in (b"Client is not properly entitled or asking for an icon", b"Missing entitlement!",
                     b"requires the com.x.y entitlement"):
            self.assertIsNotNone(macho.REFUSAL_RE.search(text), text)
        self.assertIsNone(macho.REFUSAL_RE.search(b"missing file\0 entitlement"))

    def test_a_check_may_cover_one_job_only(self):
        self.serve("two", imports={"xpc_server": ["_xpc_main"], "sandbox_check": ["_sandbox_check"]})
        self.serve("one", imports={"xpc_server": ["_xpc_main"], "sandbox_check": ["_sandbox_check"]})
        self.con.execute("INSERT INTO launchd_jobs(label, program) VALUES ('two.agent', '/usr/libexec/two')")
        got = reach.rank(self.con, {reach.BASE: ["com.x.one", "com.x.two"]})["programs"]
        self.assertEqual([(p["path"], p["partial"]) for p in got],
                         [("/usr/libexec/two", True), ("/usr/libexec/one", False)])

    def test_a_running_server_without_a_sandbox_wins_over_the_file(self):
        f = {"imports": {"self_sandbox": ["_sandbox_init"]}, "xpc_selectors": ["openURL:"], "run_as_root": True}
        self.assertTrue(reach.judge(f)["sandbox"])
        self.assertEqual(reach.judge(f, False)["sandbox"], "")


class RulesUnitTest(unittest.TestCase):
    def test_derive_prizes(self):
        f = {"path": "/x", "entitlements": {"com.apple.private.tcc.allow": ["kTCCServiceSystemPolicyAllFiles"],
                                             "com.apple.security.cs.disable-library-validation": True},
             "hardened_runtime": True, "signed": True}
        rules.derive(f)
        self.assertTrue(f["lib_validation_off"])
        self.assertFalse(f["dyld_env_allowed"])
        self.assertEqual(f["prizes"][0]["cap"], "TCC Full Disk Access")

    def test_deputy_that_checks_its_clients_is_low(self):
        def severity(**facts):
            f = dict({"path": "/usr/libexec/x", "mach_services": ["com.x"], "imports": {},
                      "entitlements": {"com.apple.private.tcc.allow": ["kTCCServiceSystemPolicyAllFiles"]}}, **facts)
            return [x for x in rules.evaluate(f) if x.rule == "IPC-TCC-DEPUTY"][0].severity
        self.assertEqual(severity(), "medium")
        self.assertEqual(severity(imports={"client_entitlement": ["_xpc_connection_copy_entitlement_value"]}), "low")
        self.assertEqual(severity(objc_markers=["valueForEntitlement:"]), "low")
        # may only read its own entitlements
        self.assertEqual(severity(imports={"sec_task": ["_SecTaskCopyValueForEntitlement"]}), "medium")
        self.assertEqual(severity(imports={"sec_task": ["_SecTaskCopyValueForEntitlement",
                                                        "_SecTaskCreateWithAuditToken"]}), "low")
        # another way in that no entitlement protects
        self.assertEqual(severity(objc_markers=["valueForEntitlement:"], is_bundle_main=True,
                                  bundle_info={"url_schemes": ["x"]}), "medium")

    def test_rules_never_crash_on_minimal_facts(self):
        f = {"path": "/x"}
        self.assertEqual(rules.evaluate(f), [])

    def test_writable_binary_severity_tracks_real_escalation(self):
        # a writable binary only escalates when the capability survives a swap or it's injectable
        def sev_for(**over):
            f = {"path": "/A.app/Contents/MacOS/A", "writable": True, "writable_reason": "file writable",
                 "prize_score": 70, "tcc_grants": [], "signed": True, "adhoc": False,
                 "prizes": [{"weight": 70, "cap": "TCC Camera", "source": "tcc-db", "key": "c"}],
                 "lib_validation_off": False, "get_task_allow": False, "dyld_env_allowed": False,
                 "is_apple": False, "owner": "tris", "mode": "0755"}
            f.update(over)
            out = list(rules.r_writable_binary(f))
            return out[0].severity if out else None
        # hardened, signed, no path-based grant, not injectable -> dead end (iTerm/Claude case)
        self.assertEqual(sev_for(), "low")
        # setuid or root -> replacing the binary runs as root
        self.assertEqual(sev_for(suid=True), "critical")
        self.assertEqual(sev_for(run_as_root=True), "critical")
        # injectable (library validation off) -> a payload rides the next launch
        self.assertEqual(sev_for(lib_validation_off=True), "high")
        # a path-based TCC grant survives the swap
        self.assertEqual(sev_for(tcc_grants=[{"client_type": 1}]), "high")
        # a debugger extension in your own home folder holds nothing you lack
        dbg = [{"weight": 60, "cap": "debugger", "source": "entitlement", "key": "d"}]
        self.assertEqual(sev_for(lib_validation_off=True, prizes=dbg), "low")
        self.assertEqual(sev_for(lib_validation_off=True, prizes=dbg, run_as_root=True), "critical")

    def test_unreadable_tcc_is_not_reported_as_missing(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "TCC.db")
            with open(bad, "w") as fh:
                fh.write("not a database")
            warnings, unread = [], []
            self.assertEqual(system.read_tcc([(bad, "user"), (d + "/none.db", "system")], warnings, unread), [])
            self.assertEqual((unread, len(warnings)), (["user"], 1))
            with mock.patch("machawkeye.system.os.stat", side_effect=PermissionError(1, "Operation not permitted")):
                system.read_tcc([(bad, "user")], warnings, unread)
            self.assertEqual(unread, ["user", "user"])

    def test_user_tcc_database_of_macos_27(self):
        with tempfile.TemporaryDirectory() as root:
            home = os.path.join(root, "Users", "alice")
            os.makedirs(home)
            warnings, unread = [], []
            self.assertEqual(system.read_tcc(system.default_tcc_dbs(root), warnings, unread), [])
            self.assertEqual((unread, len(warnings)), (["user"], 1))  # moved, not empty
            new = system.rooted(root, system.PROTECTED_TCC.replace("*", "0A1B"))
            os.makedirs(os.path.dirname(new))
            con = sqlite3.connect(new)
            con.execute("CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER)")
            con.execute("INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.chat.app', 0, 2)")
            con.commit()
            con.close()
            warnings, unread = [], []
            rows = system.read_tcc(system.default_tcc_dbs(root), warnings, unread)
            self.assertEqual([(r["client"], r["db"]) for r in rows], [("com.chat.app", "user")])
            self.assertEqual((unread, warnings), ([], []))

    def test_dylib_severity_follows_the_prize(self):
        def sev(rule, weight, cap, source="entitlement", **over):
            f = {"path": "/x", "lib_validation_off": True, "lib_validation_off_reasons": ["r"], "is_apple": False,
                 "prizes": [{"weight": weight, "cap": cap, "source": source, "key": "k"}],
                 "dylibs": [{"hijackable": True, "relative": True, "raw": "@rpath/a.dylib", "resolved": "/a.dylib"}]}
            f.update(over)
            return [x.severity for x in rule(f)]
        hijack, relocate = rules.r_dylib_hijack, rules.r_relocation
        self.assertEqual(sev(hijack, 60, "debugger"), ["low"])
        self.assertEqual(sev(hijack, 60, "debugger", run_as_root=True), ["critical"])
        self.assertEqual(sev(hijack, 60, "TCC Camera"), ["high"])
        self.assertEqual(sev(hijack, 90, "TCC Full Disk Access"), ["critical"])
        # grants unknown: an app that asks for the microphone may hold one we could not see
        mic = {"entitlements": {"com.apple.security.device.audio-input": True}}
        self.assertEqual(sev(hijack, 60, "debugger", tcc_unread=["user", "system"], **mic), ["medium"])
        self.assertEqual(sev(hijack, 60, "debugger", tcc_unread=["system"], **mic), ["low"])
        self.assertEqual(sev(hijack, 60, "debugger", tcc_unread=["user"]), ["low"])
        self.assertEqual(sev(relocate, 60, "debugger"), [])
        self.assertEqual(sev(relocate, 45, "x"), ["medium"])
        self.assertEqual(sev(relocate, 90, "x"), ["critical"])
        self.assertEqual(sev(relocate, 90, "TCC Full Disk Access", source="tcc-db(user)"), [])

    def test_injection_severity_tracks_privilege_boundary(self):
        # injecting into a debuggable binary you run as yourself gains nothing you don't have;
        # it only becomes severe when the target runs privileged or holds a real capability.
        def mk(prizes, **extra):
            f = {"path": "/x", "dyld_env_allowed": True, "dyld_env_reasons": ["r"], "lib_validation_off": True,
                 "lib_validation_off_reasons": ["r"], "get_task_allow": True, "imports": {"dlopen": ["x"]},
                 "dylibs": [], "is_apple": False, "platform_binary": False, "cs_flag_names": ["get-task-allow"],
                 "prizes": prizes, "tcc_prize_score": 0}
            ws = sorted((p["weight"] for p in prizes), reverse=True)
            sc = min(100, ws[0] + sum(3 for _ in ws[1:4])) if ws else 0
            f["prize_score"] = f["launch_prize_score"] = f["ent_prize_score"] = sc
            f.update(extra)
            return f
        dbg = mk([{"weight": 60, "cap": "debugger", "source": "entitlement", "key": "d"}])
        self.assertEqual([x.severity for x in rules.r_dyld_insert(dbg)], ["low"])
        self.assertEqual([x.severity for x in rules.r_task_port(dbg)], ["low"])
        self.assertEqual(list(rules.r_dlopen(dbg)), [])  # no real escalation -> no dlopen lead
        root = mk([{"weight": 80, "cap": "root", "source": "runs as root", "key": "root"},
                   {"weight": 60, "cap": "debugger", "source": "entitlement", "key": "d"}], run_as_root=True)
        self.assertEqual([x.severity for x in rules.r_dyld_insert(root)], ["high"])
        fda = mk([{"weight": 85, "cap": "TCC Full Disk Access", "source": "tcc-db", "key": "fda"}])
        self.assertEqual([x.severity for x in rules.r_dyld_insert(fda)], ["critical"])

    def test_always_running_daemon_triggers_not_credited(self):
        from machawkeye import triggers
        con = db.init(":memory:")
        con.execute("INSERT INTO binaries(id, path) VALUES (1, '/usr/libexec/alwayson')")
        con.execute("INSERT INTO launchd_jobs(binary_id, label, run_at_load, keep_alive) VALUES (1, 'x', 1, 0)")
        con.execute("INSERT INTO binaries(id, path) VALUES (2, '/usr/libexec/ondemand')")
        con.commit()
        self.assertTrue(triggers._always_running(con, "/usr/libexec/alwayson"))
        self.assertFalse(triggers._always_running(con, "/usr/libexec/ondemand"))
        con.close()


if __name__ == "__main__":
    unittest.main()
