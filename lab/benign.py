"""Ordinary users: browsing, downloads, SSH sessions, FTP transfers and name lookups."""

import asyncio
import ftplib
import http.client
import random
import socket
import sys
import time

import asyncssh
from services import PASSWORD, USER

SERVER = "10.66.0.10"


def browse(rng: random.Random) -> None:
    """Visit a few pages over one keep-alive connection."""
    link = http.client.HTTPConnection(SERVER, timeout=20)
    for _ in range(rng.randint(1, 12)):
        kind = rng.choices(["page", "image", "download"], [6, 5, 0.4])[0]
        link.request("GET", f"/{kind}/{rng.randint(1, 400)}", headers=_headers(rng))
        link.getresponse().read()
        time.sleep(rng.expovariate(1.5))
    link.close()


def login(rng: random.Random) -> None:
    """Log in to the site, sometimes after a typo."""
    link = http.client.HTTPConnection(SERVER, timeout=20)
    for word in (["oops"] if rng.random() < 0.2 else []) + [PASSWORD]:
        body = f"username={USER}&password={word}"
        link.request("POST", "/login", body, _headers(rng))
        link.getresponse().read()
        time.sleep(rng.uniform(0.5, 3))
    link.close()


def ssh(rng: random.Random) -> None:
    """Run a few commands in one session."""

    async def session() -> None:
        async with asyncssh.connect(
            SERVER,
            username=USER,
            password=PASSWORD,
            known_hosts=None,
            config=None,
            client_keys=None,
        ) as link:
            for _ in range(rng.randint(1, 6)):
                await link.run("work")
                await asyncio.sleep(rng.expovariate(0.5))

    asyncio.run(session())


def ftp(rng: random.Random) -> None:
    """Fetch some files."""
    with ftplib.FTP(SERVER, USER, PASSWORD, timeout=20) as link:  # noqa: S321
        for _ in range(rng.randint(1, 4)):
            link.retrbinary(f"RETR f{rng.randint(0, 19)}.bin", lambda _: None)
            time.sleep(rng.expovariate(1))


def lookup(rng: random.Random) -> None:
    """Send one or two name-lookup-sized datagrams."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        for _ in range(rng.randint(1, 2)):
            sock.sendto(rng.randbytes(rng.randint(28, 70)), (SERVER, 53))
            sock.recv(2048)


def _headers(rng: random.Random) -> dict[str, str]:
    return {"User-Agent": "Mozilla/5.0 lab", "Cookie": "s=" + "a" * rng.randint(10, 400)}


def main(worker: int, until: float) -> None:
    """Behave like one user until the deadline."""
    rng = random.Random(worker)
    actions = [browse, login, ssh, ftp, lookup]
    while time.time() < until:
        try:
            rng.choices(actions, [5, 1, 0.6, 0.5, 8])[0](rng)
        except (OSError, asyncssh.Error, ftplib.Error, http.client.HTTPException) as error:
            print("benign client:", type(error).__name__, file=sys.stderr)
        time.sleep(rng.expovariate(2.5))


if __name__ == "__main__":
    main(int(sys.argv[1]), float(sys.argv[2]))
