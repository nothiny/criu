# CRIU incremental checkpointing after restore

## Preliminary performance

I measured three paths on a 2-vCPU, 8 GiB KVM guest using Linux 6.12.121 and tmpfs. Each trial restored the same upstream checkpoint of a Python process with 1 GiB of random private anonymous memory, modified one byte in 2,621 distinct 4 KiB pages (~1%), dumped the process and restored the resulting checkpoint. The table shows medians of nine trials per path after one warmup each. The order was shuffled each round.

| CRIU path | Restore base | Recapture | New images | Restore child |
| --- | ---: | ---: | ---: | ---: |
| Upstream c4908c0, full | 509.5 ms | 463.8 ms | 1036.77 MiB | 509.8 ms |
| RFC, full | 507.6 ms | 463.1 ms | 1036.77 MiB | 509.6 ms |
| RFC, incremental | 513.8 ms | 72.0 ms | 18.16 MiB | 536.0 ms |

Relative to upstream, incremental recapture took 84.5% less time and produced 98.25% fewer new image bytes. It inherited 259,523 of 262,144 workload pages. Restoring the child cost an extra 26.1 ms. The parent chain must remain available.

The timing covers local pycriu RPC calls. The image size excludes ancestors. This test excludes persistent storage, compression, container startup and AgentENV packaging. The figures in [CRIU #3521](https://github.com/checkpoint-restore/criu/issues/3521) came from a separate prototype.

## Effect of the write rate

Both paths here use the RFC binary. Timings and sizes are medians. The last column sums the four timed phases within each trial before taking the median. The sum excludes process synchronization, SHA-256 validation, image inspection and cleanup.

| Pages modified | Mode | Trials | Base restore (ms) | Write loop (ms) | Recapture (ms) | New images (MiB) | Child restore (ms) | Timed sum (ms) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | full | 5 | 516.1 | 0.01 | 463.1 | 1036.76 | 514.5 | 1490.4 |
| 0% | incremental | 5 | 516.9 | 0.00 | 62.6 | 5.89 | 538.1 | 1119.3 |
| 1% | full | 9 | 507.6 | 1.39 | 463.1 | 1036.77 | 509.6 | 1484.4 |
| 1% | incremental | 9 | 513.8 | 3.46 | 72.0 | 18.16 | 536.0 | 1125.8 |
| 10% | full | 5 | 513.8 | 9.48 | 464.3 | 1036.76 | 511.8 | 1500.8 |
| 10% | incremental | 5 | 518.3 | 34.07 | 139.3 | 109.20 | 571.0 | 1263.1 |
| 100% | full | 5 | 512.8 | 76.56 | 462.4 | 1036.76 | 514.5 | 1571.5 |
| 100% | incremental | 5 | 515.2 | 328.64 | 464.0 | 1029.90 | 542.3 | 1851.0 |

At 1% dirty the median sum of the four phases fell by 24.3% versus upstream. At 100% dirty the sum increased by 17.8% versus the RFC full path. The results favor explicit opt-in for sparse writes.

A separate sweep with five trials per case compared full and incremental dumps on the RFC binary. At 10% dirty, recapture went from 464.3 to 139.3 ms. At 100% dirty, it went from 462.4 to 464.0 ms and the workload's write loop grew from 76.6 to 328.6 ms. This cost is consistent with first-write faults from soft-dirty tracking. All 57 measured trials passed full-mapping SHA-256 verification and parent-page checks.

## Measurement notes

* Host CPU was an Intel Xeon Gold 6430. Two independent KVM guests ran the primary test and the additional sweep on disjoint CPU sets (16–19 and 48–51, respectively), with overlapping execution. Each guest ran one case at a time and used its own upstream base image. The rates of 0%, 10% and 100% each had one warmup and five measured trials per mode.
* The workload used a 1 GiB mapping backed by random bytes from the OS, with transparent huge pages disabled on that mapping. The stride of 162,015 pages modulo 262,144 spread writes across the region. Each selected page had one byte toggled. At 0% the Python interpreter still changes memory outside the mapping.
* The incremental path used a fresh pidfd store for each branch, with tracking enabled on base restore and recapture. All child restores were untracked. The two full paths used ordinary untracked RPCs. Dump stopped the source. Each RPC timing includes starting the CRIU worker. The write timer covers only the workload loop. No storage flush was requested.
* Validation read the whole mapping before recapture and after child restore, outside the timers. This warms memory. Each case verified that the SHA-256 agreed across modes and that the exact expected number of workload pages had PE_PARENT entries. Image bytes sum the logical lengths of new .img files, including process metadata and non-workload pages. They do not measure disk traffic.
* The 1% recapture interquartile ranges were 463.2–464.3 ms upstream, 461.8–465.8 ms with RFC full and 70.8–72.7 ms with RFC incremental. Small differences between full paths should be interpreted cautiously. The comparison covers one machine, one process, a warm cache and a one-generation parent chain.
