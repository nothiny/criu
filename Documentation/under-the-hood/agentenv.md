# AgentENV shared checkpoints

The `agentenv` branch starts at upstream `v4.3.1`. It implements the AgentENV
container backend's checkpoint options in CRIU itself. Build this tree directly.
Applying the old `images/criu/patches` series again will conflict.

## Build and select the binary

Use the normal [CRIU build dependencies](../../criu/Makefile.packages),
libnet and the LZ4 headers for block compression. On Debian, include
`libnet1-dev`, `libbsd-dev` and `liblz4-dev`. Run the build as an ordinary
user. Pass an explicit Git ID when building in a linked worktree.

```sh
make -j"$(nproc)" GITID="agentenv-$(git rev-parse --short=12 HEAD)" criu
./criu/criu --version
```

Put `criu/criu` and its runtime dependencies in the environment running the
container backend. Give the runtime the absolute path there. For example,

```toml
[container]
criu_path = "/opt/criu-agentenv/criu"
shared_pages = true
shared_pages_discard = "fail"
```

For isolated runs the backend accepts `AENV_CONTAINER_CRIU_PATH`. Its shared
pages test scripts accept `SHARED_CRIU`. Run the following checks in the
runtime environment with the privileges needed by CRIU.

```sh
criu check --share-pages
criu check --feature network_lock_rpc_config
criu check --feature merge_images
criu check --feature merge_images_keep_root
```

The RPC probe advertises the upstream `network-lock` config fix already in
4.3.1. The `--userns-base ID` restore option rebases the lowest parent ID of
each UID and GID map to ID, preserving guest IDs, extent sizes and gaps. The
caller allocates disjoint host ranges. Keep `/run` on tmpfs for CRIU's
boot-local `criu.kdat` cache.

## Shared restore

Keep each image chain immutable and available until its last user exits.
A private file mapping may fault in data long after restore completes.
Truncating an image can cause SIGBUS. Use buffered local images. Streaming,
direct I/O, page servers, CRIU lazy pages and automatic deduplication are
incompatible with this path. AgentENV can provide local images through FUSE.

* `--share-pages` maps eligible raw runs of at least 64 pages with `MAP_PRIVATE`.
  Restores share the page cache. Writes create private copies. CRIU premaps the
  runs and splits its restorer descriptors at mapping boundaries. The normal
  copy path handles inherited COW pairs, short runs, LZ4 data, executable
  ranges on noexec mounts and other ineligible ranges. Only leaf tasks are
  eligible. `--share-pages-min-vma N` raises the size threshold in pages.
* By default, a dense root image backs an incremental range. CRIU copies
  newer pages over it. With a FUSE root, CRIU can replace overwritten ranges
  with anonymous pages to avoid fetching stale data. `--no-share-root-map`
  disables this layout. `--no-share-lazy-root-map` disables it for FUSE.
* `--share-upper-map` also maps long raw runs from newer local images over a
  non-FUSE root. `--share-upper-map-min-pages N` defaults to 64. The 64-page
  minimum still applies. `--share-madv-random` requests `MADV_RANDOM` on
  the mapped runs.
* Use `--share-pages-guard` on native x86-64. It returns `EINVAL` for
  `madvise(MADV_DONTNEED)`, `MADV_DONTNEED_LOCKED` and `mremap` overlapping
  mapped ranges. Without it, discard can reveal old checkpoint bytes, and
  growth past EOF can fault. The guard uses static addresses. Address reuse
  can cause later requests to fail. Above 360 disjoint ranges, CRIU closes
  the smallest gaps, which can also protect intervening anonymous pages.
  Use ordinary restore when the application requires anonymous discard or
  unrestricted remapping semantics.

## Incremental dump

Use `--share-images-root DIR` on dumps of restored tasks. Supply a trusted,
absolute directory containing only the managed image chains. CRIU saves private
`pages-*.img` mappings there as anonymous memory, including pages never faulted
in. For subsequent dumps it recognizes the complete CRIU guard program from
this branch and the AgentENV 4.1.1 series. Each shared restore builds a guard
for its own mappings when requested. Application filters remain in the image.

Pass `--share-stamp FILE` to both restore and dump. Use a separate writable
file outside the images for each live sandbox. A successful shared restore or
`--leave-running` dump can record the image's `share-id` and each task's
host PID, virtual PID and start time. A dump consumes the stamp before
resetting dirty bits. Use `--prev-images-dir` to select the parent. If the
stamp or task identity differs, CRIU copies data conservatively. It can still
inherit unmodified image pages at the same inode, file offset and address.
Use fresh dump directories and a unique `share-id` for each new checkpoint.

For raw full dumps with `--share-images-root`, `--share-fill-holes N` bridges
small zero gaps as sparse extents. N defaults to 8 pages and zero disables
filling. `--share-fill-holes-parent` enables filling on incremental dumps.
CRIU inherits a gap only if the corresponding parent bytes are verifiably
sparse. Discarded pages must never bring back nonzero data from the parent.

## Flatten a chain

Merging works offline as an ordinary user with read and hard-link access to
the source and write access to the destination. Process checkpoint and
restore privileges are unnecessary for this file operation. Create a fresh
output directory on the same filesystem as the newest dump.
Its only initial entry should be `parent` pointing to that dump. For a chain
`g2 -> g1 -> g0`, choose one of the following layouts.

```sh
# A self-contained checkpoint
mkdir full
ln -s ../g2 full/parent
criu merge-images -D full

# A checkpoint that still shares the original root
mkdir upper
ln -s ../g2 upper/parent
criu merge-images -D upper --keep-root
ln -s ../g0 upper/parent
```

CRIU follows each task and shmem pagemap through its ancestors, emits raw
page data and hard-links the other regular files. The command removes the
input link last. On failure, discard the incomplete output. With `--keep-root`
publish the new directory only after linking the retained root. Keep that
root pinned. New tasks absent from the root receive their own data.

## Regression checks

Run [the focused checks](../../test/others/agentenv/) in a disposable Linux
x86-64 VM with 4 KiB pages. Build `loop` as a normal user. The namespace and
restore checks require root in the VM, Python 3.11+, libseccomp, a static
BusyBox, a recent util-linux and a filesystem with sparse file support.

```sh
cc -static -o /tmp/agentenv-loop test/others/agentenv/loop.c
export CRIU="$PWD/criu/criu"
python3 test/others/agentenv/merge.py
python3 test/others/agentenv/restore.py
unshare --mount --propagation private sh test/others/agentenv/userns.sh /tmp/agentenv-loop
```

Run `restore.py` with `DUMP_CRIU` pointing to an AgentENV-patched 4.1.1
binary for a live upgrade check. Run it from a noexec tmpfs to exercise
the executable mapping fallback. The test verifies image identity, sparse
gaps, a change of parent, application filters, allocation growth and both
merge layouts.

Before moving the base, repeat the AgentENV `criu.sh`, `criu-merge.py`,
`sharedpages.sh` and `multinode-chain.sh` suites with isolated runtime state.
Test both ordinary and shared restore with ZDTM, including `cow03` and
`shmemfd-priv` with `--pre 2` and `--compress` separately. The branch includes
upstream fixes `70085e4f0` for inherited file offsets and `d9e46e4a7` for
premapped private memfd data. Drop backports when the new base includes them.
