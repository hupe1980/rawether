# rawether

[![CI](https://github.com/hupe1980/rawether/actions/workflows/ci.yml/badge.svg)](https://github.com/hupe1980/rawether/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/rawether.svg)](https://crates.io/crates/rawether)
[![docs.rs](https://img.shields.io/docsrs/rawether)](https://docs.rs/rawether)
[![Website](https://img.shields.io/badge/docs-website-2457d6)](https://hupe1980.github.io/rawether/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

🔌 **Raw layer-2 Ethernet I/O for Rust.** Send and receive whole Ethernet frames on a named
interface, with the kernel features that make it fast and precise: zero-copy receive rings,
hardware and software timestamps, in-kernel classic-BPF filters, batched and launch-time
(`SO_TXTIME`) transmission on Linux; BPF devices on macOS and FreeBSD. One small, safe API;
one dependency (`libc`).

For anything that lives below IP: PTP (0x88F7), LLDP (0x88CC), PRP/HSR, PROFINET, EtherCAT,
TSN streams, industrial process buses, custom test traffic.

```sh
cargo add rawether
```

```rust
use std::time::Duration;

use rawether::EtherType;

let mut sock = rawether::Config::new("eth0")
    .ethertypes([EtherType::LLDP, EtherType::PTP])   // VLAN-tagged or not
    .open()?;
rawether::drop_capabilities()?;            // CAP_NET_RAW is no longer needed

// Receive until a second passes without a frame.
while let Some(p) = sock.recv(Some(Duration::from_secs(1)))? {
    let Some(f) = p.frame() else { continue };    // too short for a header: skip, never panic
    println!("{} sent {} at {:?}", f.source(), f.ethertype(), p.timestamp());   // "… sent PTP (0x88f7) at …"
}
```

Sending is the other half: describe the header once and write frames into a buffer you reuse.

```rust
use rawether::{EtherType, FrameBuilder, MacAddr};

let mut buf = Vec::with_capacity(1518);
FrameBuilder::new(MacAddr::BROADCAST, sock.mac_address(), EtherType::LOCAL_EXPERIMENTAL_1)
    .write(&mut buf, b"hello, layer 2");                // header, payload, padded to 60 octets
sock.send(&buf)?;
```

📖 [Documentation](https://hupe1980.github.io/rawether/) ·
📚 [API reference](https://docs.rs/rawether) ·
🔐 [Threat model](THREAT_MODEL.md) ·
📝 [Changelog](CHANGELOG.md) ·
🚨 [Report a vulnerability](SECURITY.md)

## ✨ Features

- 🎯 **Filtered in the kernel.** EtherTypes, VLAN-tagged or not, compile to classic BPF, attached
  *before* the socket is bound. Or bring your own program and test it without a kernel.
- ⚡ **Zero-copy, each frame as it arrives.** Frames are borrowed from a ring shared with the
  kernel, and the compiler ends the borrow. `RxMode::throughput()` trades a millisecond for the
  highest frame rate. The steady state allocates nothing.
- 🧵 **One interface, several cores.** `Config::fanout` spreads frames over a group of sockets,
  each frame to exactly one.
- ⏱️ **Timestamps that say whose they are.** From the NIC or the kernel, for received and sent
  frames, the latter matched by id. The NIC's configuration is never lowered: safe next to `ptp4l`.
- 🚀 **Batched and timed send.** `sendmmsg` batches, and `SO_TXTIME` launch times for `etf`,
  `taprio` and `fq`, one per frame.
- 🧩 **Frames without index arithmetic.** `p.frame()` names addresses, VLAN tags, EtherType
  (`PTP (0x88f7)`) and payload, and never panics. `FrameBuilder` writes and pads frames.
- 🏷️ **VLAN tags as on the wire.** A tag the driver stripped is put back in place.
- 📊 **Losses are reported.** `stats()` counts dropped frames, `tx_errors()` missed launch times,
  and a lost link is an error, also for a loop that only polls.
- 🔁 **Any event loop.** `AsFd`, non-blocking, timed and blocking receive: `poll`, mio, tokio.
- 🛡️ **Least privilege.** `drop_capabilities()` sheds every capability once the sockets are open.
- 📈 **Measured.** Tens of microseconds to your code by default, as with libpcap; 2.7 M frames/s
  through the block ring, 1.9× libpcap ([benchmarks](https://hupe1980.github.io/rawether/docs/performance/)).

## 🖥️ Platforms

| | Linux (AF_PACKET) | macOS, FreeBSD (BPF) |
|---|---|---|
| EtherType filter, tagged or not; custom classic BPF | ✓ in kernel | ✓ in kernel |
| Multicast membership · all-multicast · promiscuous | ✓ · ✓ · ✓ | ✓ · via promiscuous · ✓ |
| Receive | TPACKET_V2 frame ring (default) or V3 block ring, `recvmsg` fallback | read buffer |
| Several sockets sharing an interface's frames (fanout) | ✓ | — |
| Receive timestamps | hardware or software, labelled | software |
| Transmit timestamps | hardware or software, by frame | — |
| Stripped VLAN tags put back | ✓ | not needed |
| Batched send | `sendmmsg` | loop |
| Launch time (`SO_TXTIME`), alone or in batches; `SO_PRIORITY`; qdisc bypass | ✓ | — |
| Drop counters | `PACKET_STATISTICS` | `BIOCGSTATS` |
| Privilege | `CAP_NET_RAW` (`drop_capabilities()` after opening) | access to `/dev/bpf*` |

Other platforms compile; `Socket::open` returns `ErrorKind::Unsupported`.

## Status

**Pre-1.0:** the API may change between minor versions; the [changelog](CHANGELOG.md) lists every
change.

**Proven**, by a test that runs on every push:

| Claim | Evidence |
|---|---|
| Filtering, VLAN tags, lengths, timestamps, drop counts, link loss, fanout, launch times, on each of the three Linux receive paths | `tests/veth.rs` on a virtual Ethernet pair, on a real kernel |
| `bpf::Program` accepts, refuses and computes what the Linux kernel does (ancillary loads excepted) | `tests/bpf_kernel.rs`: generated programs, run by both |
| Receive, filter, timestamps and counters on macOS 15, macOS 26 and FreeBSD 14 | `tests/bpf.rs` on a `feth` or `epair` pair |
| No panic and no undefined behaviour in the code that reads kernel memory and frames | Miri, and five fuzz targets |
| No allocation while receiving and sending | a counting allocator, on each path |
| `unsafe` only in the operating-system backends, each block with its reason | `#![deny(unsafe_code)]` with scoped exceptions, `clippy::undocumented_unsafe_blocks` |

**Not proven:**

- **Hardware timestamps and launch-time offload on a real card.** No test machine has one. The
  choice of NIC configuration is tested as logic, the fallback to software on a virtual interface.
- **Kernels before 5.4.** The Linux suite passes on 5.4, 5.15, 6.6 and 7.3 (`just kernels`, run
  before a release); on 4.19 part of it fails.
- **32-bit and big-endian machines.** 32-bit Linux is linted, not run; big-endian is neither.
- **Speed on physical links.** The [benchmark](https://hupe1980.github.io/rawether/docs/performance/)
  uses a virtual pair on one machine: it compares receivers, it does not predict yours.
- **Independent review.** Nobody outside the project has audited the code.

**Tested releases** — every lane runs on each push:

| Lane | What runs |
|---|---|
| `ubuntu-24.04` | unit tests; the veth suite on all three receive paths; filters against the kernel; the capability drop; clippy on 8 targets (Linux glibc, musl and 32-bit, macOS, FreeBSD, Windows); MSRV, docs, cargo-deny |
| `macos-15`, `macos-26` | unit tests; the BPF suite on a `feth` pair, as an ordinary user |
| FreeBSD 14 (VM) | unit tests; the BPF suite on an `epair` |
| Miri, fuzz | the pure parsers under Miri; five fuzz targets, 60 s each |
| `windows-2025` | build; `open` returns `Unsupported` |

Minimum: Rust 1.88; Linux 3.2 for the block ring, 4.19 for `SO_TXTIME` (from the kernel's
documentation).

## 🧪 Examples

```sh
cargo run --example sniff -- eth0 88cc     # print frames with timestamps
cargo run --example lldp  -- eth0          # announce over LLDP, list neighbours
cargo run --example echo  -- eth0 88b5     # reflect frames of one EtherType, in batches
cargo run --example txstamp -- eth0 10     # send frames, print when each one left
```

On Linux, grant the capability to the binary instead of running it as root:
`sudo setcap cap_net_raw+ep target/debug/examples/sniff`.

## 🔧 Develop

```sh
just ci                      # fmt, clippy (8 targets), tests, docs, cargo-deny, MSRV, package
just miri                     # the pure modules under Miri
just fuzz 60                  # every fuzz target for 60 s
scripts/veth-test.sh          # the kernel suite on a veth pair, every receive path (Linux, sudo)
scripts/veth-test.sh --docker # the same from any host with Docker
just kernels                  # the same on Linux 5.4 to the newest, in QEMU
just site                     # check and build the website (needs Zola)
```

The website's sources are in [`site/`](site); it is built with [Zola](https://www.getzola.org/)
and deployed to GitHub Pages from `main`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
