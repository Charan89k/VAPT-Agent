"""Local lab servers for tests: one deliberately weak, one hardened, one that
answers 200 to everything (soft-404)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Weak(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.29"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html", extra=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def do_OPTIONS(self):
        self._send(200, "", extra=[("Allow", "GET, HEAD, OPTIONS, PUT, DELETE, TRACE")])

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):  # must never be reached
        self.server.posts += 1
        self._send(200, "posted")

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        origin = self.headers.get("Origin")
        extra = [("X-Powered-By", "PHP/7.2.1"), ("Set-Cookie", "SESSID=abc123; Path=/")]
        if origin:
            extra += [("Access-Control-Allow-Origin", origin),
                      ("Access-Control-Allow-Credentials", "true")]
        p = u.path
        if p == "/":
            return self._send(200, "<html><a href='/search?q=hi'>s</a> <a href='/go?next=/home'>g</a>"
                                   "<a href='http://other.example/x?y=1'>off</a>"
                                   "<form action='/item'><input name='id'></form></html>", extra=extra)
        if p == "/.git/HEAD":
            return self._send(200, "ref: refs/heads/main\n", "text/plain")
        if p == "/.env":
            return self._send(200, "DB_PASSWORD=hunter2\nAPI_KEY=xyz\n", "text/plain")
        if p == "/static/":
            return self._send(200, "<title>Index of /static</title>")
        if p == "/admin":
            return self._send(200, "<h1>Admin panel</h1><table>users</table>")
        if p == "/search":
            return self._send(200, f"<p>Results for {q.get('q','')}</p>")
        if p == "/item":
            v = q.get("id", "")
            if "'" in v:
                return self._send(500, "You have an error in your SQL syntax; check the manual that "
                                       "corresponds to your MySQL server version")
            return self._send(200, f"item {v}")
        if p == "/go":
            self.send_response(302)
            self.send_header("Location", q.get("next", "/"))
            self.end_headers()
            return
        return self._send(404, "Traceback (most recent call last):\n  File app.py line 3")


class Hardened(Weak):
    server_version = "nginx"

    def do_OPTIONS(self):
        self._send(200, "", extra=self._sec() + [("Allow", "GET, HEAD, OPTIONS")])

    def _sec(self):
        return [("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                ("Set-Cookie", "SESSID=abc; HttpOnly; Secure; SameSite=Lax")]

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            return self._send(200, "<a href='/search?q=a'>s</a><a href='/go?next=/x'>g</a>", extra=self._sec())
        if u.path == "/search":
            import html
            return self._send(200, "<p>" + html.escape(q.get("q", [""])[0]) + "</p>", extra=self._sec())
        if u.path == "/go":
            self.send_response(302)
            self.send_header("Location", "/home")
            self.end_headers()
            return
        if u.path == "/admin":
            return self._send(302, "", extra=[("Location", "/login")])
        return self._send(404, "Not found", extra=self._sec())


class Soft404(Weak):
    def do_GET(self):
        return self._send(200, "<html>Welcome home</html>")


def start(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.posts = 0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
