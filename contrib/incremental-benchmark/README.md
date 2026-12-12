# Incremental checkpointing after restore

This standalone [pycriu workload](bench.py) measures the RPC path proposed in
[CRIU #3521](https://github.com/checkpoint-restore/criu/issues/3521). It restores
a process with 1 GiB of random private anonymous memory, modifies a fraction
of its pages, checkpoints it again and verifies the restored child.

With 1% of workload pages modified, median recapture time fell from 463.8 ms
to 72.0 ms. Child restore took an extra 26.1 ms. At 100% dirty, tracking
increased write time and gave no recapture benefit. These results come
from a warm-cache KVM guest using tmpfs.

[Full report](REPORT.md) · [Samples](results/samples.csv) · [Medians and quartiles](results/summary.csv)

## Verify the published results

Run this from `contrib/incremental-benchmark` with Python 3.10 or newer.
No CRIU installation or special privileges are needed to check the data.

```bash
python3 summarize.py results
git diff --exit-code -- results/samples.csv results/summary.csv
```

The script reads [primary.jsonl](results/primary.jsonl) and
[sweep.jsonl](results/sweep.jsonl), checks sample coverage, SHA-256 equality
and page inheritance, then regenerates both CSVs. Sample 0 is a warmup
for each case. The medians and inclusive quartiles exclude warmups.
The [SHA-256 manifest](results/build-sha256.txt) identifies the two original
binaries and the exact workload script.

## Reproduce the measurements

Use an isolated x86-64 Linux VM with 4 KiB pages, 8 GiB RAM, tmpfs with
at least 4 GiB free, soft-dirty tracking and pidfd store support.
The original setup used Debian trixie, Linux 6.12.121, Python 3.13
and python3-protobuf. See the [build instructions](../../CONTRIBUTING.md#building-from-source)
for CRIU dependencies. Build both revisions with the same toolchain.

* Upstream [c4908c0](https://github.com/checkpoint-restore/criu/commit/c4908c01723f8a9fa074601f533b07a11d454b8c) produced the base checkpoint for each suite.
* The [RFC revision 3bcc3ff](https://github.com/nothiny/criu/commit/3bcc3ff1d0bd3a97eeef80186cc1356cf41d1168) is the parent of the benchmark commit. The benchmark branch includes this patch.

Start in the benchmark directory of a checkout of `bench/incremental-after-restore`.
Set `upstream` to a separate checkout of the upstream revision. Build as a regular user.

```bash
upstream=/path/to/upstream-tree
patched="$(git rev-parse --show-toplevel)"
make -C "$upstream" -j12
make -C "$patched" -j12
```

In the VM, run the following as root from the same benchmark directory.
Both binaries use the RFC tree's pycriu. The scratch directory holds all
temporary images, logs and new results. Adjust `/dev/shm` if needed.

```bash
set -euo pipefail
upstream=/path/to/upstream-tree
bench="$PWD"
patched="$(realpath ../..)"
export PYTHONPATH="$patched/lib"
cd "$(mktemp -d /dev/shm/criu-perf.XXXXXXXX)"
"$patched/criu/criu" check --feature pidfd_store
"$patched/criu/criu" check --feature mem_dirty_track
python3 -u "$bench/bench.py" --upstream "$upstream/criu/criu" --patched "$patched/criu/criu" \
    --mib 1024 --rounds 9 --rates 1 | tee primary.log
python3 -u "$bench/bench.py" --upstream "$upstream/criu/criu" --patched "$patched/criu/criu" \
    --mib 1024 --rounds 5 --rates 0 10 100 --modes full incremental | tee sweep.log
for suite in primary sweep; do
    sed -n 's/^SAMPLE //p' "$suite.log" > "$suite.jsonl"
done
python3 "$bench/summarize.py" .
echo "$PWD"
```

The commands run the suites in sequence for convenience. The published runs
overlapped on two guests with separate CPU sets. Each suite uses a fresh
random mapping, so digests change between runs. Within a suite, all modes
start from the same base and write the same pages at each rate. The workload
checks PID, mapping address, SHA-256 and the number of inherited pages before
emitting each sample.
