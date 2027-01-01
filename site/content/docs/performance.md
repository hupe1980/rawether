+++
title = "Performance"
description = "Receive rate and latency of rawether's AF_PACKET rings against libpcap (pcap crate) and pnet_datalink, with the method and the command to reproduce it."
weight = 125

[extra]
seo_title = "AF_PACKET vs libpcap vs pnet: Rust benchmarks · rawether"
group = "Help"
+++

By default a frame reaches you in tens of microseconds, as with libpcap. The block ring receives 2.7 M frames/s without loss, 1.9× libpcap's rate.

| Receiver | Frames/s received | Received of 500 000 | Latency p50 | p99 | max |
|---|---|---|---|---|---|
| rawether, frame ring (default) | 1 164 k | 100.0 % (worst run 99.7 %) | 30 µs | 906 µs | 2 985 µs |
| rawether, block ring (`RxMode::throughput()`) | 2 686 k | 100.0 % | 544 µs | 2 304 µs | 4 993 µs |
| rawether, plain (`recvmsg`) | 1 761 k | 96.2 % (worst run 90.9 %) | 38 µs | 1 319 µs | 3 332 µs |
| pcap 2 (libpcap, immediate mode) | 1 441 k | 100.0 % | 41 µs | 1 264 µs | 3 126 µs |
| pnet_datalink 0.35 | 1 102 k | 53.6 % (worst run 52.2 %) | 39 µs | 895 µs | 2 193 µs |

Medians of five runs over a virtual Ethernet pair on 2027-01-01: Linux 7.0.14 (Docker Desktop), 14 CPUs, aarch64, Rust 1.101.0. The machine was busy with other work, which shows in the p99 and max columns.

## Reading the numbers

- **For latency, use the frame ring, the default.** Each frame wakes the reader as it arrives. Its p50 and those of the plain path, libpcap and pnet differ by less than this machine's noise. On the block ring a lone frame waits for the block timeout, 1 ms.
- **For throughput, use the block ring.** The frame ring is in libpcap's range.
- **To ride out a paused reader, enlarge the ring.** The frame ring's 4 096 slots hold 3 ms of this flood, and it lost up to 0.3 %. libpcap's buffer holds about three times as many of these short frames, and it lost none.
- **One system call per frame cannot keep up** with this sender: see the plain path and pnet.
- **Measure on your own hardware.** A virtual pair inside a VM is not a network card: the table compares receivers on one machine.

## Method

- **Pair:** a veth pair in one container (`rwbench0` → `rwbench1`).
- **Sender:** rawether, the same for every receiver.
- **Throughput:** 500 000 frames of 60 octets, sent in batches of 64 as fast as possible. The rate is counted from a receiver's first frame to its last.
- **Latency:** 5 000 frames, one every 200 µs, each carrying its `CLOCK_MONOTONIC` send time. The receiver records receipt time minus send time.
- **Filters:** rawether and pcap filter the test EtherType in the kernel (`ether proto 0x88b5` for pcap). pnet has no kernel filter, so it receives everything and filters in user space, as its users do.
- **End of a run:** the sender sends end-of-run frames after the measured traffic, because libpcap ignores its timeout in immediate mode.

## Reproduce

```sh
scripts/bench.sh --docker     # any host with Docker
scripts/bench.sh              # Linux with libpcap-dev; the harness runs with sudo
```

The harness is [`bench/`](https://github.com/hupe1980/rawether/tree/main/bench), a crate of its own that is not part of the published package.
