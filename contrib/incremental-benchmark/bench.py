#!/usr/bin/env python3
"""Measure CRIU restore -> modify -> dump -> verified restore using pycriu."""
import argparse
import contextlib
import ctypes
import hashlib
import json
import math
import mmap
import os
from pathlib import Path
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from pycriu import criu, images

PAGE = mmap.PAGESIZE
MIB = 1024 * 1024


def worker(mib):
    data = mmap.mmap(-1, mib * MIB, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    if Path('/sys/kernel/mm/transparent_hugepage').exists():
        data.madvise(mmap.MADV_NOHUGEPAGE)
    for i in range(mib):
        data[i*MIB:(i+1)*MIB] = os.urandom(MIB)
    address = ctypes.addressof(ctypes.c_char.from_buffer(data))
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
    pages = len(data) // PAGE
    stride = 162015
    modify_ns = 0
    assert math.gcd(stride, pages) == 1
    while True:
        Path('pending').write_text(f'{os.getpid()} {address} {modify_ns} {hashlib.sha256(data).hexdigest()}')
        Path('pending').rename('ready')
        signal.sigwait({signal.SIGUSR1})
        n = int(Path('command').read_text())
        t0 = time.perf_counter_ns()
        for i in range(n):
            data[((i * stride + 17) % pages) * PAGE] ^= 1
        modify_ns = time.perf_counter_ns() - t0


def digest(pid, writes=None):
    if writes is not None:
        Path('command').write_text(str(writes))
        os.kill(pid, signal.SIGUSR1)
    deadline = time.monotonic() + 45
    while not Path('ready').exists():
        if time.monotonic() > deadline:
            raise RuntimeError('workload did not respond')
        time.sleep(.002)
    owner, addr, modify_ns, sha = Path('ready').read_text().split()
    Path('ready').unlink()
    if int(owner) != pid:
        raise RuntimeError('workload PID mismatch')
    return int(addr), sha, round(int(modify_ns) / 1e6, 3)


def checkpoint(binary, directory, pid=None, store=None):
    req = criu()
    req.use_binary(binary)
    if pid:
        directory.mkdir()
        req.opts.pid = pid
    if store is not None:
        req.opts.track_mem = True
        req.opts.pidfd_store_sk = store.fileno()
        if pid:
            req.opts.parent_img = '../base'
    req.opts.images_dir_fd = os.open(directory, os.O_DIRECTORY)
    req.opts.log_file = 'dump.log' if pid else 'restore.log'
    req.opts.log_level = 2
    try:
        start = time.perf_counter_ns()
        response = req.dump() if pid else req.restore()
        elapsed_ms = (time.perf_counter_ns() - start) / 1e6
        if pid:
            os.waitpid(pid, 0)
        return round(elapsed_ms, 3), None if pid else response.pid
    except Exception:
        log = directory / req.opts.log_file
        if log.exists():
            print(log.read_text()[-1600:])
        raise
    finally:
        os.close(req.opts.images_dir_fd)


def inherited(directory, pid, start, pages):
    with (directory / f'pagemap-{pid}.img').open('rb') as f:
        entries = images.load(f)['entries'][1:]
    count = 0
    for pe in entries:
        if pe.get('flags', 0) & 1:
            lo = pe['vaddr']
            hi = lo + (pe.get('nr_pages') or pe['compat_nr_pages']) * PAGE
            count += max(0, min(hi, start + pages * PAGE) - max(lo, start)) // PAGE
    return count


def reap(pid):
    try:
        if os.waitpid(pid, os.WNOHANG)[0] == 0:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def run(opts, pid):
    base, child = Path('base'), Path('child')
    addr, base_sha, _ = digest(pid)
    pages = opts.mib * MIB // PAGE
    initial, _ = checkpoint(opts.upstream, base, pid=pid)
    print('BASE', json.dumps(dict(mib=opts.mib, page_size=PAGE, sha256=base_sha, dump_ms=initial)))
    expected = {0: base_sha}
    rng = random.Random(3521)
    jobs = [(rate, mode) for rate in opts.rates for mode in opts.modes]
    for sample in range(opts.rounds + 1):
        rng.shuffle(jobs)
        for rate, mode in jobs:
            writes = round(pages * rate / 100)
            binary = opts.upstream if mode == 'upstream' else opts.patched
            inc = mode == 'incremental'
            with (socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) if inc else contextlib.nullcontext()) as store:
                restore_ms, task = checkpoint(binary, base, store=store)
                if task != pid:
                    raise RuntimeError('unexpected restored PID')
                address, before, modify_ms = digest(task, writes)
                if address != addr or expected.setdefault(rate, before) != before:
                    raise RuntimeError('different input to recapture')
                dump_ms, _ = checkpoint(binary, child, task, store)
            files = [p for p in child.glob('*.img') if p.is_file() and not p.is_symlink()]
            image_bytes = sum(p.stat().st_size for p in files)
            pages_bytes = sum(p.stat().st_size for p in files if p.name.startswith('pages-'))
            child_ms, task = checkpoint(binary, child)
            restored_address, after, _ = digest(task, 0)
            if task != pid or (restored_address, after) != (addr, before):
                raise RuntimeError('descendant digest mismatch')
            reap(task)
            parent_pages = inherited(child, pid, addr, pages)
            if parent_pages != (pages - writes if inc else 0):
                raise RuntimeError(f'unexpected number of inherited pages {parent_pages}, wrote {writes}')
            print('SAMPLE', json.dumps(dict(sample=sample, mode=mode, dirty_pct=rate, mib=opts.mib,
                  pages=pages, dirty_pages=writes, inherited_pages=parent_pages, restore_ms=restore_ms,
                  modify_ms=modify_ms, recapture_ms=dump_ms, child_restore_ms=child_ms, image_bytes=image_bytes,
                  pages_bytes=pages_bytes, before_sha256=before, after_sha256=after, verified=True)))
            shutil.rmtree(child)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--mib', type=int, default=1024)
    p.add_argument('--rates', type=int, nargs='+', default=[1])
    p.add_argument('--rounds', type=int, default=7)
    p.add_argument('--modes', nargs='+', choices=['upstream','full','incremental'], default=['upstream','full','incremental'])
    p.add_argument('--upstream', type=os.path.abspath, required=True)
    p.add_argument('--patched', type=os.path.abspath, required=True)
    opts = p.parse_args()
    if min(opts.rates) < 0 or max(opts.rates) > 100 or opts.mib <= 0 or opts.rounds <= 0:
        p.error('invalid benchmark parameters')
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):
        raise OSError('PR_SET_CHILD_SUBREAPER failed')
    script = os.path.abspath(__file__)
    with tempfile.TemporaryDirectory(dir='.') as temp:
        os.chdir(temp)
        proc = subprocess.Popen([sys.executable, script, 'worker', str(opts.mib)], start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            run(opts, proc.pid)
        finally:
            reap(proc.pid)
            proc.wait()
            os.chdir('..')
    print('PASS', flush=True)


if __name__ == '__main__':
    if sys.argv[1:2] == ['worker']:
        worker(int(sys.argv[2]))
    else:
        main()
