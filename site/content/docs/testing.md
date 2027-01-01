+++
title = "Testing"
description = "How rawether is tested: real kernels over virtual Ethernet pairs, BPF compared with the kernel's, Miri, fuzzing and CI on Linux, macOS, FreeBSD and Windows."
weight = 120

[extra]
seo_title = "How rawether is tested · rawether"
group = "Security"
+++

rawether's claims about kernel behaviour are tested against real kernels, and every [threat model](@/docs/threat-model.md) class names the test that guards it. CI runs on every push.

## Layers

| Layer | What it checks | Where it runs |
|---|---|---|
| Unit tests | The ring walkers on hand-made blocks and slots (including corrupt ones), VLAN re-insertion over every small input, the BPF validator and interpreter, configuration checks, MAC parsing | Every platform, no privileges |
| Compile-fail doc tests | A `Packet` cannot outlive the next `recv`; a `Socket` cannot be shared between threads | Every platform |
| veth suite (`tests/veth.rs`) | Filters, VLAN tags, timestamps, truncation, jumbo frames, floods received or counted as dropped, fanout without duplicates, launch times, error codes, close-on-exec | Linux, on a veth pair, once on each of the three receive paths |
| Kernel comparison (`tests/bpf_kernel.rs`) | Thousands of generated filters: the kernel and `bpf::Program` accept the same ones, and get the same result on the same frame | Linux, no privileges |
| Other kernels (`scripts/kernel-test.sh`) | The veth suite, the kernel comparison and the capability drop on Linux 5.4, 5.15, 6.6 and the newest kernel, with launch times through `etf` and `fq` | Any machine with Docker and QEMU, before a release |
| Allocation test | The steady-state receive loop makes zero allocations, counted by a global allocator | Linux, all paths |
| Capability drop (`tests/drop_capabilities.rs`) | Refusal while a second thread exists; afterwards every thread's sets are empty, the bounding set lost the network capabilities, the socket still works | Linux, as its own single-threaded program |
| Link loss | Link down and interface deletion end a waiting receive within 100 ms, and a polling one learns of it after the frames that came before; frames return after link up | Linux, on private veth pairs |
| Miri | The pure modules (ring walk, VLAN re-insertion, BPF, frame view, BPF records, the hardware-timestamp decision) run without undefined behaviour | CI |
| Fuzzing | `frame_view`, `bpf_program`, `ring_walk`, `bpf_record`, `vlan_reinsert`, 60 s each | CI |
| BPF suite (`tests/bpf.rs`) | Filtering of tagged and untagged frames, timestamps, own frames hidden, 1 000 frames received or counted, truncation, timeouts, multicast membership without root | macOS 15 and 26 (`feth`, as a user), FreeBSD 14 (`epair`) |
| BPF record layouts | macOS and FreeBSD records, malformed and truncated ones, against the platform's own header | Every platform |
| Windows | Build and unit tests; `open` returns `Unsupported` | CI |

## Running it

```sh
cargo test                       # unit tests, any platform
scripts/veth-test.sh             # the kernel suite, Linux, with sudo
scripts/veth-test.sh --docker    # the same in a Linux container, from any host
scripts/bpf-test.sh              # the BPF suite on macOS (sudo for the pair) or FreeBSD (root)
just ci                          # every local gate
just kernels                     # the kernel suite on other kernels, in QEMU
just miri                        # the pure modules under Miri
just fuzz 60                     # every fuzz target for 60 s
```

`veth-test.sh` creates the pair `rawether0`/`rawether1`, builds the test binary as you, and runs only that binary with privileges. The launch-time half of the suite runs only where the kernel has the `etf` and `fq` qdiscs. Docker Desktop's kernel does not; GitHub's Ubuntu runners and the kernels of `kernel-test.sh` do.

## Testing your own code

- **Filters:** `bpf::Program::run` interprets a program like the kernel. Unit-test your filters on byte arrays, without a socket. See [Filtering frames](@/docs/filtering.md#testing-a-filter-without-a-kernel).
- **Protocol logic:** write your handlers against `&[u8]`, not against `Packet`, and feed them frames from tests.
- **End to end:** a veth pair is two interfaces joined by a virtual cable. Send on one end and receive on the other, as rawether's own suite does:

```sh
sudo ip link add rawether0 type veth peer name rawether1
sudo ip link set rawether0 up && sudo ip link set rawether1 up
```
