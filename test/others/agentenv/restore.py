#!/usr/bin/env python3
"""Check a live task across raw, mixed LZ4 and flattened checkpoint chains."""

import contextlib
import ctypes
import errno
import hashlib
import mmap
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def binary(name):
    path = shutil.which(name)
    if not path:
        raise FileNotFoundError(name)
    return str(Path(path).resolve())


CRIU = binary(os.environ.get("CRIU", "criu"))
LEGACY = binary(os.environ["DUMP_CRIU"]) if "DUMP_CRIU" in os.environ else None
PAGE = os.sysconf("SC_PAGE_SIZE")
MIB = 1024 * 1024


def change(data, generation):
    if generation == 1:
        # The 4 MiB probe must be at least one 2 MiB THP from every g2 write.
        # Soft-dirty can mark a whole huge page even after a one-byte change.
        data[3 * MIB:5 * MIB] = b"U" * (2 * MIB)
    elif generation == 2:
        data[6 * MIB:7 * MIB] = b"C" * MIB
        data[MIB:MIB + 100 * PAGE:PAGE] = b"S" * 100


def install_app_filter():
    # A real application rule must survive a re-dump alongside CRIU's guard.
    seccomp = ctypes.CDLL("libseccomp.so.2")
    seccomp.seccomp_init.restype = ctypes.c_void_p
    ctx = ctypes.c_void_p(seccomp.seccomp_init(0x7fff0000))  # SCMP_ACT_ALLOW
    assert ctx.value
    try:
        nr = seccomp.seccomp_syscall_resolve_name(b"getpriority")
        assert nr >= 0
        deny = 0x50000 | errno.EACCES  # SCMP_ACT_ERRNO
        assert seccomp.seccomp_rule_add(ctx, deny, nr, 0) == 0
        assert seccomp.seccomp_load(ctx) == 0
    finally:
        seccomp.seccomp_release(ctx)


def worker():
    signals = {signal.SIGUSR1, signal.SIGUSR2}
    for sig in signals:
        signal.signal(sig, lambda *_: None)
    signal.pthread_sigmask(signal.SIG_BLOCK, signals)
    install_app_filter()
    data = bytearray(b"P" * (8 * MIB))
    addr = ctypes.addressof(ctypes.c_char.from_buffer(data))
    prot = mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC
    executable = mmap.mmap(-1, MIB, flags=mmap.MAP_PRIVATE, prot=prot)
    executable[:] = b"X" * MIB
    xaddr = ctypes.addressof(ctypes.c_char.from_buffer(executable))
    # One gap is zero from birth. Discard a different, populated range in g1.
    sparse = mmap.mmap(-1, 256 * PAGE, flags=mmap.MAP_PRIVATE)
    sparse.madvise(mmap.MADV_NOHUGEPAGE)
    sparse[:80 * PAGE] = b"A" * (80 * PAGE)
    sparse[84 * PAGE:] = b"B" * (172 * PAGE)
    saddr = ctypes.addressof(ctypes.c_char.from_buffer(sparse))
    generation = 0
    while True:
        Path("pending").write_text(f"{addr} {xaddr} {saddr}")
        os.rename("pending", f"ready{generation}")
        if signal.sigwait(signals) == signal.SIGUSR1:
            break
        generation += 1
        change(data, generation)
        if generation == 1:
            sparse.madvise(mmap.MADV_DONTNEED, 160 * PAGE, 4 * PAGE)

    try:
        os.getpriority(os.PRIO_PROCESS, 0)
    except PermissionError as exc:
        assert exc.errno == errno.EACCES
    else:
        raise AssertionError("application filter lost")

    assert executable[:] == b"X" * MIB
    assert sparse[:80 * PAGE] == b"A" * (80 * PAGE)
    assert sparse[80 * PAGE:84 * PAGE] == bytes(4 * PAGE)
    assert sparse[84 * PAGE:160 * PAGE] == b"B" * (76 * PAGE)
    assert sparse[160 * PAGE:164 * PAGE] == (b"\0" if generation else b"B") * (4 * PAGE)
    assert sparse[164 * PAGE:] == b"B" * (92 * PAGE)

    # Discarding dirty COW pages would silently expose the checkpoint bytes.
    data[PAGE] = ord("Q")
    libc = ctypes.CDLL(None, use_errno=True)
    page = (addr + PAGE) // PAGE * PAGE
    assert libc.madvise(ctypes.c_void_p(page), PAGE, 4) == -1
    assert ctypes.get_errno() == errno.EINVAL
    assert data[PAGE] == ord("Q")

    # glibc realloc normally tries mremap first. File growth can SIGBUS.
    data[PAGE] = ord("P")
    data.extend(bytes(32 * MIB))
    expected = bytearray(b"P" * (8 * MIB))
    for i in range(1, generation + 1):
        change(expected, i)
    assert data[:len(expected)] == expected
    assert not any(data[len(expected):])
    Path(f"passed{generation}").touch()
    signal.pause()


def wait_file(name):
    for _ in range(500):
        if Path(name).is_file():
            return
        time.sleep(0.01)
    raise TimeoutError(name)


def run(action, images, *args, criu=CRIU):
    cmd = [criu, action, "-D", images, *args]
    result = subprocess.run(cmd, capture_output=True, check=False, timeout=30)
    if result.returncode:
        raise RuntimeError(f"{cmd}: {result.stderr[-1500:]!r}")


def dump_task(pid, name, *args, criu=CRIU):
    run("dump", name, "-t", str(pid), "--network-lock", "skip", "--share-stamp",
        str(Path("stamp").resolve()), "--share-images-root", str(Path.cwd()), *args, criu=criu)


def dump(script):
    cmd = ["unshare", "--pid", "--fork", "setsid", sys.executable, script, "worker"]
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as p:
        pid = None
        try:
            wait_file("ready0")
            pid = int(Path(f"/proc/{p.pid}/task/{p.pid}/children").read_text().strip())
            for i in range(3):
                name = f"g{i}"
                Path(name).mkdir()
                if i:
                    os.kill(pid, signal.SIGUSR2)
                    wait_file(f"ready{i}")
                args = ["--prev-images-dir", f"../g{i - 1}"] if i else []
                if i == 1 and not LEGACY:
                    args.append("--share-fill-holes-parent")
                if i < 2:
                    args.append("--leave-running")
                elif not LEGACY:
                    args.append("--compress-block=256K")
                dump_task(pid, name, *args, criu=LEGACY or CRIU)
                assert Path("stamp").exists() == (i < 2)
            pid = None
        finally:
            if pid:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGKILL)
            if p.poll() is None:
                p.kill()


def backing(pid, address):
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        bounds, _, _, _, inode, *_ = line.split()
        start, end = (int(n, 16) for n in bounds.split("-"))
        if start <= address < end:
            return int(inode)
    raise AssertionError("missing test mapping")


def inode(layer):
    image, = Path(layer).glob("pages-*.img")
    return image.stat().st_ino


def restore(layer, *args, criu=CRIU):
    run("restore", layer, "-d", "--pidfile", str(Path("pid").resolve()),
        "--share-pages", "--share-pages-guard", *args, criu=criu)
    pid = int(Path("pid").read_text())
    Path("pid").unlink()
    return pid


def redump(source, target, generation, criu=CRIU):
    # Use g0 for both dumps. Soft-dirty tracking from g1 is invalid against g0.
    pid = restore(source, "--share-stamp", str(Path("stamp").resolve()), criu=criu)
    try:
        Path(target).mkdir()
        dump_task(pid, target, "--prev-images-dir", "../g0")
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)
        raise
    verify(target, generation, "g0", target if generation else None)


def verify(layer, generation, base, upper=None):
    args = ["--share-upper-map", "--share-madv-random"] if upper else []
    pid = restore(layer, *args)
    try:
        status = Path(f"/proc/{pid}/status").read_text().splitlines()
        count = next(int(s.split()[1]) for s in status if s.startswith("Seccomp_filters:"))
        assert count == 2, (layer, count)
        addr, xaddr, saddr = map(int, Path("ready0").read_text().split())
        if layer == "g0" or (layer == "g1" and not LEGACY):
            assert backing(pid, saddr + 82 * PAGE) == inode(base)
        noexec = os.statvfs(layer).f_flag & os.ST_NOEXEC
        assert backing(pid, xaddr) == (0 if noexec else inode(base))
        assert backing(pid, addr + PAGE) == inode(base)
        if upper:
            assert backing(pid, addr + 4 * MIB) == inode(upper)
        os.kill(pid, signal.SIGUSR1)
        wait_file(f"passed{generation}")
        Path(f"passed{generation}").unlink()
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)
    print(f"PASS  {layer} backing, bytes, sparse gaps, filters, discard and growth", flush=True)


def check():
    script = str(Path(__file__).resolve())
    with tempfile.TemporaryDirectory(dir=".") as temp, contextlib.chdir(temp):
        dump(script)
        originals = {f: hashlib.sha256(f.read_bytes()).digest() for f in Path().glob("g*/pages-*.img")}
        verify("g0", 0, "g0")
        verify("g1", 1, "g0", "g1")
        verify("g2", 2, "g0", "g1")
        redump("g0", "live", 0, criu=LEGACY or CRIU)
        redump("g1", "different-parent", 1)
        for name in ("full", "keep"):
            Path(name).mkdir()
            parent = Path(name, "parent")
            parent.symlink_to("../g2")
            run("merge-images", name, *(["--keep-root"] if name == "keep" else []))
            assert not parent.is_symlink()
            if name == "keep":
                parent.symlink_to("../g0")
                verify(name, 2, "g0", name)
            else:
                verify(name, 2, name)
        for f, digest in originals.items():
            assert hashlib.sha256(f.read_bytes()).digest() == digest


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable the memory checks")
    if sys.argv[1:] == ["worker"]:
        worker()
    else:
        check()
