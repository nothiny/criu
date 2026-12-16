#!/usr/bin/env python3
"""Run as root in an isolated Linux x86-64 test environment with CRIU on PATH."""

import contextlib
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

CRIU = os.environ.get("CRIU", "criu")
PAGE = os.sysconf("SC_PAGE_SIZE")
SIZE = 1024 * 1024


def worker():
    signal.signal(signal.SIGUSR1, lambda *_: None)
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
    data = bytearray(b"P" * SIZE)
    addr = ctypes.addressof(ctypes.c_char.from_buffer(data))
    Path("pending").write_text(str(addr))
    os.rename("pending", "ready")
    signal.sigwait({signal.SIGUSR1})

    # Discarding dirty COW pages would silently expose the checkpoint bytes.
    data[PAGE] = ord("Q")
    libc = ctypes.CDLL(None, use_errno=True)
    page = (addr + PAGE) // PAGE * PAGE
    assert libc.madvise(ctypes.c_void_p(page), PAGE, 4) == -1
    assert ctypes.get_errno() == errno.EINVAL
    assert data[PAGE] == ord("Q")

    # glibc realloc normally tries mremap first. File growth can SIGBUS.
    data[PAGE] = ord("P")
    data.extend(bytes(32 * SIZE))
    assert data[:SIZE] == b"P" * SIZE
    assert not any(data[SIZE:])
    Path("passed").touch()
    signal.pause()


def wait_file(name):
    for _ in range(500):
        if Path(name).is_file():
            return
        time.sleep(0.01)
    raise TimeoutError(name)


def check():
    script = str(Path(__file__).resolve())
    with tempfile.TemporaryDirectory(dir=".") as temp, contextlib.chdir(temp):
        Path("images").mkdir()
        cmd = ["unshare", "--pid", "--fork", "setsid", sys.executable, script, "worker"]
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as leader:
            try:
                wait_file("ready")
                pid = Path(f"/proc/{leader.pid}/task/{leader.pid}/children").read_text().strip()
                subprocess.run([CRIU, "dump", "-t", pid, "-D", "images", "--network-lock", "skip"],
                               check=True, timeout=30)
            finally:
                if leader.poll() is None:
                    leader.kill()

        image, = Path("images").glob("pages-*.img")
        original = hashlib.sha256(image.read_bytes()).digest()
        subprocess.run([CRIU, "restore", "-d", "-D", "images", "--pidfile", str(Path("pid").resolve()),
                        "--share-pages", "--share-pages-guard"], check=True, timeout=30)
        pid = int(Path("pid").read_text())
        try:
            addr = int(Path("ready").read_text())
            for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
                bounds, _, _, _, inode, *_ = line.split()
                start, end = (int(n, 16) for n in bounds.split("-"))
                if start <= addr + PAGE < end:
                    assert int(inode) == image.stat().st_ino
                    break
            else:
                raise AssertionError("missing test mapping")
            os.kill(pid, signal.SIGUSR1)
            wait_file("passed")
            assert hashlib.sha256(image.read_bytes()).digest() == original
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        print("PASS  image-backed bytearray discard and growth")


if __name__ == "__main__":
    if sys.argv[1:] == ["worker"]:
        worker()
    else:
        check()
