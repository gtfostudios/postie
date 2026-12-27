#!/usr/bin/env python3
"""Differential parity suite: runs identical HTTP/1.1 & HTTPS cases on postie and curl."""
from __future__ import annotations

import base64
import gzip
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import zlib


class _DiffHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, body: bytes, headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(code)
        for k, v in (headers or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        self._send(200, b"1234567890abcdef", [("X-Head", "yes"), ("Content-Type", "text/plain")])

    def do_GET(self) -> None:
        if self.path == "/hello":
            self._send(200, b"hello-diff-world", [("Content-Type", "text/plain"), ("X-Echo", "1")])
        elif self.path.startswith("/search?"):
            self._send(200, self.path.encode())
        elif self.path == "/headers":
            ua = self.headers.get("User-Agent", "")
            acc = self.headers.get("Accept", "")
            self._send(200, f"ua={ua}|accept={acc}".encode())
        elif self.path == "/auth":
            want = "Basic " + base64.b64encode(b"alice:secret").decode()
            ok = self.headers.get("Authorization") == want
            self._send(200 if ok else 401, b"authorized" if ok else b"denied")
        elif self.path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            for part in (b"alpha-", b"beta-", b"gamma"):
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/gzip":
            data = gzip.compress(b"gzip-diff-payload-12345")
            self._send(200, data, [("Content-Encoding", "gzip")])
        elif self.path == "/deflate":
            data = zlib.compress(b"deflate-diff-payload-67890")
            self._send(200, data, [("Content-Encoding", "deflate")])
        elif self.path == "/chunked-gzip":
            data = gzip.compress(b"chunked-gzip-diff-ok")
            mid = len(data) // 2
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Connection", "close")
            self.end_headers()
            for part in (data[:mid], data[mid:]):
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/redir-final":
            self._send(200, b"arrived:GET")
        elif self.path == "/loop":
            self._send(302, b"", [("Location", "/loop")])
        elif self.path == "/err404":
            self._send(404, b"not-found-body")
        elif self.path == "/cookie-set":
            self._send(200, b"set", [("Set-Cookie", "sid=abc123; Path=/")])
        elif self.path == "/cookie-check":
            self._send(200, self.headers.get("Cookie", "").encode())
        else:
            self._send(200, b"ok")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        if self.path == "/post":
            ct = self.headers.get("Content-Type", "")
            self._send(200, f"{ct}|{body.decode(errors='replace')}".encode())
        elif self.path == "/r302":
            self._send(302, b"", [("Location", "/redir-final")])
        elif self.path == "/r307":
            self._send(307, b"", [("Location", "/r307-final")])
        elif self.path == "/r307-final":
            self._send(200, f"arrived:POST:{body.decode(errors='replace')}".encode())
        else:
            self._send(200, body)

    def log_message(self, format: str, *args: object) -> None:
        return


def _make_ca_and_leaf(td: str) -> tuple[str, str, str]:
    ca_key = os.path.join(td, "ca.key")
    ca_crt = os.path.join(td, "ca.crt")
    srv_key = os.path.join(td, "srv.key")
    srv_csr = os.path.join(td, "srv.csr")
    srv_crt = os.path.join(td, "srv.crt")
    ext_f = os.path.join(td, "ext.cnf")
    with open(ext_f, "w", encoding="utf-8") as fh:
        fh.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", ca_key, "-out", ca_crt, "-days", "1",
            "-subj", "/CN=DiffTestCA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", srv_key, "-out", srv_csr, "-subj", "/CN=localhost",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", srv_csr,
            "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
            "-out", srv_crt, "-days", "1", "-extfile", ext_f,
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
    )
    return ca_crt, srv_crt, srv_key


def _closed_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _run(tool: str, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([tool, *args], capture_output=True, timeout=15)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: diff_vs_curl.py <postie_bin> [curl_bin]", file=sys.stderr)
        return 2
    postie = sys.argv[1]
    curl = sys.argv[2] if len(sys.argv) >= 3 else (shutil.which("curl") or "/usr/bin/curl")

    td = tempfile.mkdtemp(prefix="postie-diff-")
    ca_crt, srv_crt, srv_key = _make_ca_and_leaf(td)

    http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DiffHandler)
    hport = http_srv.server_address[1]
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(srv_crt, srv_key)
    https_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DiffHandler)
    https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)
    tport = https_srv.server_address[1]
    threading.Thread(target=https_srv.serve_forever, daemon=True).start()

    dead_port = _closed_port()
    base = f"http://127.0.0.1:{hport}"
    sbase = f"https://localhost:{tport}"
    resolve = f"localhost:{tport}:127.0.0.1"

    p_out = os.path.join(td, "p.out")
    c_out = os.path.join(td, "c.out")
    p_hdr = os.path.join(td, "p.hdr")
    c_hdr = os.path.join(td, "c.hdr")
    p_jar = os.path.join(td, "p.jar")
    c_jar = os.path.join(td, "c.jar")

    results: list[dict[str, object]] = []

    def check_case(name: str, args: list[str], mode: str = "exact_stdout") -> None:
        pr = _run(postie, args)
        cr = _run(curl, args)
        ok = pr.returncode == cr.returncode
        detail = f"rc={pr.returncode}/{cr.returncode}"
        if ok:
            if mode == "exact_stdout":
                ok = pr.stdout == cr.stdout
                if not ok:
                    detail += f" stdout_mismatch p={pr.stdout[:80]!r} c={cr.stdout[:80]!r}"
            elif mode == "headers_ci":
                pl = pr.stdout.decode(errors="replace").lower()
                cl = cr.stdout.decode(errors="replace").lower()
                ok = ("x-echo: 1" in pl and "x-echo: 1" in cl and "hello-diff-world" in pl) or (
                    "x-head: yes" in pl and "x-head: yes" in cl
                )
                if not ok:
                    detail += " header_check_failed"
            elif mode == "exit_only":
                pass
        results.append({"name": name, "ok": ok, "detail": detail})

    try:
        check_case("plain_get", ["-s", f"{base}/hello"])
        check_case("include_headers", ["-s", "-i", f"{base}/hello"], "headers_ci")
        check_case("head_request", ["-s", "-I", f"{base}/hello"], "headers_ci")
        check_case("post_data", ["-s", "-d", "a=1&b=2", f"{base}/post"])
        check_case("json_post", ["-s", "--json", '{"ok":true}', f"{base}/post"])
        check_case("get_urlencode", ["-s", "-G", "--data-urlencode", "q=a b&c", f"{base}/search"])
        check_case("header_override_suppress", ["-s", "-H", "User-Agent: test-ua", "-H", "Accept:", f"{base}/headers"])
        check_case("basic_auth", ["-s", "-u", "alice:secret", f"{base}/auth"])
        check_case("chunked_decode", ["-s", f"{base}/chunked"])
        check_case("compressed_gzip", ["-s", "--compressed", f"{base}/gzip"])
        check_case("compressed_deflate", ["-s", "--compressed", f"{base}/deflate"])
        check_case("chunked_gzip", ["-s", "--compressed", f"{base}/chunked-gzip"])
        check_case("redirect_302_post_to_get", ["-s", "-L", "-d", "x=1", f"{base}/r302"])
        check_case("redirect_307_preserves_post", ["-s", "-L", "-d", "x=1", f"{base}/r307"])
        check_case("max_redirs_loop_exit_47", ["-s", "-L", "--max-redirs", "2", f"{base}/loop"], "exit_only")
        check_case("fail_404_exit_22", ["-s", "-f", f"{base}/err404"])
        check_case("fail_with_body_404", ["-s", "--fail-with-body", f"{base}/err404"])
        check_case("devnull_writeout", ["-s", "-o", "/dev/null", "-w", "%{http_code}:%{size_download}", f"{base}/hello"])

        # -o file + -w
        po = _run(postie, ["-s", "-o", p_out, "-w", "%{http_code}:%{size_download}", f"{base}/hello"])
        co = _run(curl, ["-s", "-o", c_out, "-w", "%{http_code}:%{size_download}", f"{base}/hello"])
        ok_o = (
            po.returncode == co.returncode == 0
            and po.stdout == co.stdout
            and open(p_out, "rb").read() == open(c_out, "rb").read()
        )
        results.append({"name": "output_file_and_writeout", "ok": ok_o, "detail": f"rc={po.returncode}/{co.returncode}"})

        # -D dump header
        pd = _run(postie, ["-s", "-D", p_hdr, f"{base}/hello"])
        cd = _run(curl, ["-s", "-D", c_hdr, f"{base}/hello"])
        ok_d = (
            pd.returncode == cd.returncode == 0
            and pd.stdout == cd.stdout
            and "x-echo: 1" in open(p_hdr, encoding="utf-8", errors="replace").read().lower()
            and "x-echo: 1" in open(c_hdr, encoding="utf-8", errors="replace").read().lower()
        )
        results.append({"name": "dump_header", "ok": ok_d, "detail": f"rc={pd.returncode}/{cd.returncode}"})

        # -c / -b cookie round-trip
        _run(postie, ["-s", "-c", p_jar, f"{base}/cookie-set"])
        _run(curl, ["-s", "-c", c_jar, f"{base}/cookie-set"])
        pb = _run(postie, ["-s", "-b", p_jar, f"{base}/cookie-check"])
        cb = _run(curl, ["-s", "-b", c_jar, f"{base}/cookie-check"])
        ok_b = pb.returncode == cb.returncode == 0 and pb.stdout == cb.stdout == b"sid=abc123"
        results.append({"name": "cookie_jar_roundtrip", "ok": ok_b, "detail": f"p={pb.stdout!r} c={cb.stdout!r}"})

        # HTTPS cases
        check_case("https_cacert_resolve", ["-s", "--cacert", ca_crt, "--resolve", resolve, f"{sbase}/hello"])
        check_case("https_insecure", ["-s", "-k", "--resolve", resolve, f"{sbase}/hello"])
        check_case("https_untrusted_exit_60", ["-s", "--resolve", resolve, f"{sbase}/hello"], "exit_only")
        check_case("conn_refused_exit_7", ["-s", f"http://127.0.0.1:{dead_port}/"], "exit_only")
    finally:
        http_srv.shutdown()
        https_srv.shutdown()
        shutil.rmtree(td, ignore_errors=True)

    passed = sum(1 for r in results if r["ok"])
    failed = [r for r in results if not r["ok"]]
    print(json.dumps({
        "postie": postie,
        "curl": curl,
        "passed": passed,
        "total": len(results),
        "failed": failed,
    }, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
