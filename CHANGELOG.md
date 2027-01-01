# Changelog

All notable changes to rawether are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2027-01-01

Lower latency by default, several sockets per interface, and errors that were silent are reported.

### Upgrading from 0.2

| 0.2 | 0.3 |
|---|---|
| `RxMode::Auto`: the block ring | the frame ring; ask for the block ring with `RxMode::throughput()` |
| `RxMode::low_latency()` | nothing: it is the default |
| `RxMode::Ring(RingConfig { .. })` | `RxMode::BlockRing(BlockRingConfig { .. })` |
| `RxPath::Ring` | `RxPath::BlockRing` |
| `Config::buffer_size`: rawether's read buffer on the plain path | the kernel's receive buffer, on every Linux path |
| a send error with a message, its code lost | the system's own error: `raw_os_error()` is set |
| `tx_time` with `qdisc_bypass` opened, and launch times were ignored | `open` fails with `InvalidInput` |
| `Socket` was `Sync` on macOS and FreeBSD | `Send`, not `Sync`, on every platform |

### Added

- `Config::fanout` with `Fanout` and `FanoutMode`: several sockets share an interface's frames
  (`PACKET_FANOUT`), by flow, in turn, by CPU or by NIC queue, optionally rolling over from a full
  socket. A socket is closed until it has joined, so no frame is delivered twice. Linux; `open`
  fails elsewhere.
- `Socket::send_batch_at`: a batch in which every frame has its own launch time.
- `RxMode::throughput()`: the block ring with its default geometry.
- Each GitHub release carries a software bill of materials (CycloneDX).

### Changed

- The default receive path on Linux is the per-frame ring: a lone frame no longer waits up to a
  millisecond for its block. The ring takes 8 MiB per socket; the block ring took 4 MiB.
- A frame larger than a slot of the frame ring is delivered whole, through a copy the kernel
  queues; if the receive buffer has no room for it, the frame is cut and marked truncated.
- `Socket::send_batch` takes `&self`.
- `bpf::Program::new` refuses everything the Linux kernel refuses, and names the instruction:
  unknown instructions, division by a constant zero, constant shifts of 32 or more, reads of
  scratch memory that no path wrote.

### Fixed

- A socket that only polls (`try_recv`, or non-blocking mode) never learned that its link was
  down or its interface gone on either ring: it reported "nothing waiting" for ever.
- Hardware timestamps on cards that stamp PTP frames but not every frame: rawether asked only for
  every frame, was refused, and delivered software stamps, for transmitted frames as well.
- `bpf::Program::run` shifts by a register value of 32 or more as the kernel does, and indexed
  loads wrap as the kernel's do.
- The drop counter on macOS and FreeBSD went backwards when the kernel's counter wrapped.
- Windows builds no longer depend on `libc`.
- The documentation on launch times: without a qdisc for them frames leave at once, `etf` takes only
  TAI, and `fq` only the monotonic clock before Linux 7.2.

## [0.2.0] - 2026-11-09

### Added

- Transmit timestamps: `Config::tx_timestamping`, `Socket::next_tx_id`, `Socket::tx_timestamp`
  and `TxTimestamp`. Each frame's id is exact on Linux 6.13 and later (`SCM_TS_OPT_ID`); hardware
  transmit stamping follows the never-lower rule.
- `timestamp_info` and `Socket::timestamp_info`: what an interface stamps and its PTP hardware
  clock (`TimestampInfo::phc_path`), without privilege.
- `TxErrors::timestamps_lost`; example `txstamp`.
- The BPF suite runs on macOS 15, macOS 26 (`feth`) and FreeBSD 14 (`epair`) in CI.
- Published receive benchmarks against `pcap` and `pnet_datalink` (website, `scripts/bench.sh`).
- A low-latency per-frame receive ring: `RxMode::FrameRing(FrameRingConfig)` and
  `RxMode::low_latency()` (TPACKET_V2, zero-copy), reported as `RxPath::FrameRing`.
- `EtherType`: a typed EtherType with names for 21 well-known types (IEEE registry), `Display`
  as `PTP (0x88f7)`, and `is_length()`.

### Changed

- `TxErrors::total` is now `TxErrors::dropped` (launch-time drops only).
- EtherTypes are typed: `Config::ethertypes` and `bpf::Program::ethertypes` take names, numbers
  or both (`[EtherType::PTP]`, `&[0x88b5u16]`); `Frame::ethertype` returns `EtherType`;
  `FrameBuilder::new` takes one.

### Fixed

- Builds for musl targets (an ioctl request is now cast to the libc's own type); CI lints
  `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
- Joining a multicast group on FreeBSD failed with `EINVAL`: the request is now a link-layer
  address (`AF_LINK`). On macOS, where joining needs root, the error says so and names
  `promiscuous(true)` as the alternative.
- macOS and FreeBSD: closing a socket left its multicast groups joined on the interface. The
  socket now leaves them when dropped.

## [0.1.0] - 2026-11-09

First release. (0.0.1 reserved the name and contains no code.)

### Added

- `Socket` over one named interface: `recv` (blocking, timed, non-blocking), `try_recv`, `send`,
  `send_batch`, `send_at`, `stats`, `tx_errors`, `timestamping`, `set_nonblocking`,
  `AsFd`/`AsRawFd`.
- `Config`: EtherType filters (untagged, 802.1Q, 802.1ad, double-tagged), custom classic-BPF
  filters, multicast membership, all-multicast, promiscuous mode, receive mode, timestamping,
  `SO_PRIORITY`, `SO_TXTIME`, qdisc bypass, VLAN restoration, own-traffic suppression.
- Linux backend: AF_PACKET with a TPACKET_V3 receive ring and a `recvmsg` fallback, the filter
  attached before bind, hardware and software timestamps, `sendmmsg`, `SO_TXTIME` with
  error-queue reporting, `PACKET_STATISTICS`.
- macOS and FreeBSD backend: BPF devices with in-kernel filters, multicast membership and
  software timestamps.
- `Packet` with captured and wire length, the timestamp and its source (`Hardware`, `Software`,
  `User`), and whether a stripped VLAN tag was put back.
- `Frame`: a panic-free view of a frame's Ethernet header (addresses, up to two VLAN tags,
  EtherType, payload), over any byte slice or through `Packet::frame()`. `FrameBuilder` writes
  frames into a reused `Vec` or a fixed slice, zero-padded to 60 octets; `Frame::reply` answers
  a frame. `VlanTag` and `TagKind` with range-checked fields.
- `TxErrors`: launch-time drops by reason (missed deadline, invalid parameters).
- `bpf::Program`: an EtherType filter builder, a validator matching the kernel's checks, and an
  interpreter.
- `drop_capabilities()` and `clock_now()`.
- Examples `sniff`, `lldp`, `echo`; a veth-pair test suite on both receive paths; Miri, fuzzing
  and a FreeBSD lane in CI.
- The threat model, rendered on docs.rs as `rawether::threat_model`, and a website with guides:
  <https://hupe1980.github.io/rawether/>.

### Security

- `drop_capabilities()` holds for the whole process: it clears the ambient and bounding sets as
  well, and refuses while another thread still holds a capability.
- Hardware timestamping never lowers the NIC's device-wide configuration, so it is safe next to
  `ptp4l`.
- A receive returns the socket's error when the link goes down or the interface disappears,
  instead of spinning.

[Unreleased]: https://github.com/hupe1980/rawether/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/hupe1980/rawether/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hupe1980/rawether/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hupe1980/rawether/releases/tag/v0.1.0
