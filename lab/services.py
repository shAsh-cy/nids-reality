"""Throwaway servers for the isolated lab. Credentials are dummies and exist only here."""

import asyncio
import random
import socketserver
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import asyncssh
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import ThreadedFTPServer

USER, PASSWORD = "labuser", "correct-horse"


class Site(BaseHTTPRequestHandler):
    """A small site with pages, downloads, a login form and a search box."""

    protocol_version = "HTTP/1.1"
    timeout = 60

    def do_GET(self) -> None:
        """Serve a page whose size depends on its path."""
        path = urllib.parse.urlparse(self.path).path
        sizes = {"/download": (200_000, 3_000_000), "/image": (8_000, 120_000)}
        low, high = next((v for k, v in sizes.items() if path.startswith(k)), (800, 20_000))
        self._reply(200, random.Random(path).randint(low, high))

    def do_POST(self) -> None:
        """Check a login attempt."""
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = urllib.parse.parse_qs(body)
        ok = form.get("password") == [PASSWORD]
        self._reply(200 if ok else 401, 900 if ok else 420)

    def _reply(self, status: int, size: int) -> None:
        body = (b"<p>denied</p>" if status == 401 else b"<p>ok</p>").ljust(size, b"x")
        self.send_response(status)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        """Stay quiet."""


class SshAuth(asyncssh.SSHServer):
    """Password authentication for the dummy user."""

    def password_auth_supported(self) -> bool:
        """Offer password login."""
        return True

    def validate_password(self, username: str, password: str) -> bool:
        """Accept only the dummy credentials."""
        return (username, password) == (USER, PASSWORD)


async def _shell(process: asyncssh.SSHServerProcess) -> None:
    size = random.randint(50, 60_000)
    process.stdout.write("x" * size)
    process.exit(0)


async def _ssh() -> None:
    key = asyncssh.generate_private_key("ssh-ed25519")
    await asyncssh.listen(
        "0.0.0.0",
        22,
        server_host_keys=[key],
        server_factory=SshAuth,
        process_factory=_shell,
    )
    await asyncio.Event().wait()


def _ftp(home: Path) -> None:
    for i in range(20):
        (home / f"f{i}.bin").write_bytes(b"x" * random.randint(500, 400_000))
    authorizer = DummyAuthorizer()
    authorizer.add_user(USER, PASSWORD, str(home), perm="elr")
    handler = type("Handler", (FTPHandler,), {"authorizer": authorizer})
    ThreadedFTPServer(("0.0.0.0", 21), handler).serve_forever()  # noqa: S104


class Echo(socketserver.BaseRequestHandler):
    """DNS-like UDP responder."""

    def handle(self) -> None:
        """Answer with a slightly larger datagram."""
        data, sock = self.request
        sock.sendto(data + b"y" * random.randint(16, 300), self.client_address)


def main() -> None:
    """Run every service."""
    ThreadingHTTPServer.request_queue_size = 256
    web = ThreadingHTTPServer(("0.0.0.0", 80), Site)  # noqa: S104
    udp = socketserver.ThreadingUDPServer(("0.0.0.0", 53), Echo)  # noqa: S104
    with tempfile.TemporaryDirectory() as home:
        targets = (web.serve_forever, udp.serve_forever, lambda: _ftp(Path(home)))
        for target in targets:
            threading.Thread(target=target, daemon=True).start()
        asyncio.run(_ssh())


if __name__ == "__main__":
    main()
