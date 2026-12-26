"""Local web dashboard (``machawkeye serve``).

Stdlib only. Binds to 127.0.0.1, requires a per-run token on every API call
(blocks CSRF from web pages) and checks the Host header (blocks DNS
rebinding). The SQL console runs on a read-only connection.
"""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

from . import __version__, db, queries, report, rules, views

WEB_DIR = os.path.join(os.path.dirname(__file__), "web")
STATUSES = {"new", "investigating", "confirmed", "false-positive", "reported", "wontfix"}


class App:
    def __init__(self, dbpath: str):
        self.dbpath = os.path.abspath(dbpath)
        self.token = secrets.token_urlsafe(24)
        self.lock = threading.Lock()
        self.ro = db.readonly(self.dbpath)
        self.ro.execute("PRAGMA query_only=ON")
        self.rw = sqlite3.connect(self.dbpath, check_same_thread=False)
        self.rw.row_factory = sqlite3.Row


def _int(qs, key, default):
    try:
        return int(qs.get(key, [default])[0])
    except (TypeError, ValueError):
        return default


def make_handler(app: App, allowed_hosts):
    class Handler(BaseHTTPRequestHandler):
        server_version = "MacHawkEye/" + __version__

        def log_message(self, fmt, *args):  # quiet
            pass

        # -------------------------------------------------------------- utils
        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            return host in allowed_hosts

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                             "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj: Any, code: int = 200) -> None:
            self._send(code, json.dumps(obj, default=str).encode())

        def _auth(self) -> bool:
            if not self._host_ok():
                self._json({"error": "bad host"}, 403)
                return False
            if self.path.startswith("/api/") and self.headers.get("X-MHE-Token") != app.token:
                self._json({"error": "missing/invalid token"}, 403)
                return False
            return True

        # ------------------------------------------------------------- routes
        def do_GET(self):
            if not self._auth():
                return
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            g = lambda k, d=None: qs.get(k, [d])[0]
            try:
                if u.path in ("/", "/index.html"):
                    with open(os.path.join(WEB_DIR, "index.html"), "rb") as fh:
                        html = fh.read().replace(b"__MHE_TOKEN__", app.token.encode())
                    return self._send(200, html, "text/html; charset=utf-8")
                with app.lock:
                    con = app.ro
                    if u.path == "/api/overview":
                        ov = views.overview(con)
                        ov["db"] = app.dbpath
                        return self._json(ov)
                    if u.path == "/api/findings":
                        sev = [s for s in (g("severity") or "").split(",") if s] or None
                        return self._json(views.findings(con, severity=sev, rule=g("rule"), category=g("category"),
                                                         vendor=g("vendor"), search=g("search"), status=g("status"),
                                                         limit=_int(qs, "limit", 300), offset=_int(qs, "offset", 0)))
                    if u.path == "/api/binaries":
                        return self._json(views.binaries(con, search=g("search"), flt=g("filter"),
                                                         order=g("order", "risk"), limit=_int(qs, "limit", 300),
                                                         offset=_int(qs, "offset", 0)))
                    if u.path == "/api/binary":
                        b = views.binary(con, g("id", ""))
                        return self._json(b if b else {"error": "not found"}, 200 if b else 404)
                    if u.path == "/api/queries":
                        return self._json(queries.QUERIES)
                    if u.path == "/api/rules":
                        return self._json(rules.rules_catalog())
                    if u.path == "/api/ent":
                        return self._json(views.entitlement_holders(con, g("pattern", "*")))
                    if u.path == "/api/mach":
                        return self._json(views.mach_service(con, g("pattern", "")))
                    if u.path == "/api/sipgraph":
                        from . import sipgraph
                        edges = [dict(r) for r in con.execute("SELECT parent_path, parent_id, child_path, child_id, "
                                                              "kind, confidence FROM spawn_edges")]
                        flagged: Dict[str, List[Dict[str, Any]]] = {}
                        for r in con.execute("SELECT path, rule, severity FROM findings WHERE category='sip' "
                                             "OR rule='FS-TMP-RACE'"):
                            flagged.setdefault(r[0], []).append({"rule": r[1], "severity": r[2]})
                        n = con.execute("SELECT COUNT(DISTINCT path) FROM sip_inheritors").fetchone()[0]
                        return self._json({"roots": sipgraph.roots(con), "edges": edges, "flagged": flagged,
                                           "inheritors": n})
                    if u.path == "/api/paths":
                        from . import correlate
                        paths = correlate.attack_paths(con, min_severity=g("min", "medium"),
                                                       limit=_int(qs, "limit", 200), db_path=app.dbpath)
                        return self._json({"summary": correlate.summary(paths),
                                           "paths": [p.to_dict() for p in paths]})
                    if u.path == "/api/triggers":
                        from . import triggers
                        return self._json(triggers.discover(con, g("id", "")))
                    if u.path == "/api/verification":
                        from . import verify
                        return self._json(verify.latest(con, _int(qs, "id", -1)) or {})
                    if u.path == "/api/draft":
                        return self._json({"markdown": report.bounty_draft(con, _int(qs, "id", -1))})
                    if u.path == "/api/report":
                        fmt = g("format", "md")
                        ctype = {"html": "text/html; charset=utf-8", "md": "text/markdown; charset=utf-8"}.get(
                            fmt, "application/json")
                        return self._send(200, report.render(con, fmt, g("min", "low"),
                                                             db_path=app.dbpath).encode(), ctype)
                return self._json({"error": "not found"}, 404)
            except KeyError as exc:
                return self._json({"error": str(exc)}, 404)
            except Exception as exc:
                return self._json({"error": "%s: %s" % (type(exc).__name__, exc)}, 500)

        def do_POST(self):
            if not self._auth():
                return
            u = urlparse(self.path)
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(min(n, 1_000_000)) or b"{}")
            except (ValueError, json.JSONDecodeError):
                return self._json({"error": "bad json"}, 400)
            try:
                with app.lock:
                    if u.path == "/api/query":
                        q = queries.by_id(body.get("id", "")) if body.get("id") else None
                        sql = q["sql"] if q else str(body.get("sql", ""))
                        return self._json(db.query(app.ro, sql, limit=int(body.get("limit", 5000))))
                    if u.path == "/api/verify":
                        from . import verify
                        rows = verify.resolve_finding(app.rw, str(int(body.get("id", -1))))
                        if not rows:
                            return self._json({"error": "finding not found"}, 404)
                        opts = {"probe": bool(body.get("probe")), "trace": 0, "trigger_cmd": None}
                        v = verify.verify_finding(app.rw, rows[0], opts)
                        verify.save(app.rw, v, opts)
                        return self._json(verify.latest(app.rw, v.finding_id))
                    if u.path == "/api/triage":
                        status = str(body.get("status", ""))
                        if status not in STATUSES:
                            return self._json({"error": "bad status"}, 400)
                        views.set_finding_status(app.rw, int(body["id"]), status, body.get("notes"))
                        return self._json({"ok": True})
                return self._json({"error": "not found"}, 404)
            except sqlite3.Error as exc:
                return self._json({"error": "SQL error: %s" % exc}, 400)
            except Exception as exc:
                return self._json({"error": "%s: %s" % (type(exc).__name__, exc)}, 500)

    return Handler


def make_server(dbpath: str, host: str = "127.0.0.1", port: int = 8765):
    app = App(dbpath)
    allowed = {"127.0.0.1", "localhost", "::1", host}
    httpd = ThreadingHTTPServer((host, port), make_handler(app, allowed))
    return httpd, app


def serve(dbpath: str, host: str = "127.0.0.1", port: int = 8765, open_browser: bool = False) -> None:
    httpd, app = make_server(dbpath, host, port)
    url = "http://%s:%d/" % ("localhost" if host in ("127.0.0.1", "::1") else host, httpd.server_address[1])
    print("MacHawkEye dashboard: %s  (db: %s)  Ctrl+C to stop" % (url, app.dbpath))
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: listening on %s exposes your scan results to the network." % host)
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
