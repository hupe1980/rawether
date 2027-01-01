+++
title = "Receiving frames"
description = "Receive raw Ethernet frames in Rust: zero-copy AF_PACKET rings and their size, blocking and polled receive, VLAN tags, fanout over threads and drop counts."
weight = 40

[extra]
seo_title = "Receive raw Ethernet frames in Rust · rawether"
group = "Guides"
+++

## Receive calls

| Call | Waits |
|---|---|
| `sock.recv(None)` | Until a frame arrives |
| `sock.recv(Some(timeout))` | At most `timeout`; `Ok(None)` if nothing arrived |
| `sock.try_recv()` | Not at all; `Ok(None)` if nothing is waiting |

A socket opened with `.nonblocking(true)`, or switched with `set_nonblocking(true)`, never waits, whatever timeout you pass. That is the mode for [event loops](@/docs/event-loops.md).

## What a packet tells you

| Method | Returns |
|---|---|
| `data()` | The captured octets, from the destination MAC address, without the FCS |
| `original_len()` | The frame's length on the wire |
| `is_truncated()` | Whether `data()` is shorter than the frame |
| `timestamp()` | When it was received, and by whose clock (see [Timestamps](@/docs/timestamps.md)) |
| `vlan_restored()` | Whether a VLAN tag the driver stripped was put back |

A `Packet` borrows the socket until the next receive. Copy what you need to keep (`p.data().to_vec()`), or process the frame in place, which is what makes the loop allocation-free.

## Reading the header

`p.frame()` returns the frame's Ethernet header as named fields, or `None` when fewer octets were captured than the header announces:

```rust
use rawether::EtherType;

if let Some(f) = p.frame() {
    let src = f.source();          // MacAddr
    let dst = f.destination();
    for tag in f.vlan_tags() {     // outer first: none, one or two
        println!("vlan {} pcp {} dei {}", tag.vid(), tag.pcp(), tag.dei());
    }
    match f.ethertype() {
        EtherType::PTP => handle_ptp(f.payload()),
        other => eprintln!("{src} → {dst}: {other}"), // e.g. "LLDP (0x88cc)"
    }
}
```

`Frame::new(bytes)` gives the same view over any byte slice, which keeps your protocol code testable without a socket. Some details:

- **Tags.** The view steps over up to two 802.1Q (0x8100) or 802.1ad (0x88A8) tags. Those are exactly the tags the [EtherType filter](@/docs/filtering.md) steps over, so a frame the filter let through for type `x` has `ethertype() == x`. (One exception: a frame with three tags whose outer one the driver stripped passes the filter and shows its third tag.)
- **Payload.** It is everything after the EtherType, *including padding*: Ethernet does not say where your protocol's data ends, so short frames carry zeros up to 60 octets. For a truncated packet, it is only the captured part; check `p.is_truncated()`.
- **802.3 lengths.** A value below 0x0600 in the EtherType position is a length (802.3/LLC framing). It is reported unchanged; `f.ethertype().is_length()` says so.

## Receive paths

`Socket::rx_path()` tells you how frames reach your process:

| `RxPath` | Platform | How |
|---|---|---|
| `FrameRing` | Linux | A ring of slots in memory shared with the kernel, one per frame (TPACKET_V2). Read in place, handed over as it arrives. The default |
| `BlockRing` | Linux | A ring of blocks with many frames each (TPACKET_V3). Read in place, the highest frame rate, but a lone frame waits for its block, 1 ms at least |
| `Plain` | Linux | One `recvmsg` per frame. Used when you ask for it, or when `Auto` finds the kernel refusing the ring |
| `Bpf` | macOS, FreeBSD | A BPF device's read buffer. Each `read` returns every frame waiting |

Choose with `Config::rx_mode`:

```rust
use rawether::{Config, FrameRingConfig, RxMode};

// The default: each frame as it arrives.
let a = Config::new("eth0").rx_mode(RxMode::Auto);
// Recording or counting at high frame rates, where a millisecond does not matter.
let b = Config::new("eth0").rx_mode(RxMode::throughput());
// Room for longer bursts: 16 384 slots of 2 KiB (32 MiB).
let c = Config::new("eth0")
    .rx_mode(RxMode::FrameRing(FrameRingConfig { frame_count: 16_384, ..FrameRingConfig::default() }));
// One system call per frame, and no shared memory.
let d = Config::new("eth0").rx_mode(RxMode::Plain);
```

With `Auto`, a ring the kernel refuses (for example under a memory limit) becomes the plain path; check `rx_path()` if it matters to you. A ring you name, `RxMode::FrameRing` or `RxMode::BlockRing`, fails `open` with the reason instead. A geometry that cannot work, or whose size overflows, is refused before any system call.

## Sizing the ring

**The frame ring** has 4 096 slots of 2 048 octets (8 MiB):

- **`frame_count` is how many frames can wait** while your code is busy.
- **`frame_size` is the size of a slot**, about 80 octets of headers included. The default holds a standard 1 500-octet frame. A larger one still arrives whole, through a copy that costs one more system call; on a link with jumbo frames, slots that hold them avoid that (`frame_size: 9_216`).

**The block ring** has 64 blocks of 64 KiB (4 MiB), with a 1 ms block timeout:

- **`block_count` is how many bursts the ring absorbs.** At low rates the kernel hands over a block after `retire_ms`, often holding a single frame. So the block count, not the byte size, is how many sparse frames wait.
- **`block_size` sets how many frames one wake-up delivers** at high rates. It must be a power of two and a multiple of the page size. A frame larger than a block is cut short and marked truncated.
- **`retire_ms` bounds the delay the ring adds** when traffic is light.
- **`frame_size` does not cap a frame.** Frames are packed by their own length.

Rings are locked into memory where the limit (`RLIMIT_MEMLOCK`) allows, and mapped normally otherwise.

**`Config::buffer_size`** (1 MiB by default) is the kernel's receive buffer beside the ring. On Linux it bounds what waits on the plain path, the copies of frames larger than a slot, and unread transmit timestamps; without `CAP_NET_ADMIN` the system caps it at `net.core.rmem_max`. It never limits how large one frame can be, with one exception: a copy that finds it full is not kept, so that frame is cut to its slot and marked truncated. On macOS and FreeBSD it is the BPF device's buffer.

## Several sockets, one interface

When one core is not enough, let several sockets share an interface's frames, each on its own thread. Every frame reaches exactly one of them (Linux):

```rust
use rawether::{Config, Fanout, FanoutMode};

let config = Config::new("eth0").fanout(Fanout::new(1, FanoutMode::Cpu));
for _ in 0..4 {
    let mut sock = config.open()?;
    std::thread::spawn(move || while let Ok(Some(p)) = sock.recv(None) { handle(p.data()) });
}
```

| `FanoutMode` | Picks the socket by |
|---|---|
| `Cpu` | The CPU the frame arrived on: cheapest, if the NIC spreads its queues over CPUs |
| `Queue` | The NIC queue the frame arrived on |
| `LoadBalance` | Turn, one frame each: even, but frames of one sender end up on different sockets |
| `Hash` | The flow, so one flow stays in order on one socket. Flows are told apart by IP addresses and ports, so frames of *other* protocols (PTP, GOOSE, LLDP) may all reach the same socket |

The number names the group within the network namespace. Give every member the same interface, mode, filter and `see_outgoing`. With `Fanout { rollover: true, ..Fanout::new(1, FanoutMode::Cpu) }`, a full socket passes its frames on to another member. A socket receives nothing until it has joined, so nothing is delivered twice while the group forms; a few frames may be missed in that instant.

## VLAN tags

Many Linux drivers strip the outer 802.1Q or 802.1ad tag and pass it to the kernel as metadata (VLAN offload). rawether puts it back by default, so you see the frame as it was on the wire. On the rings it uses 4 octets of head-room reserved in front of each frame, so there is still no copy. `vlan_restored()` tells you when this happened, and `original_len()` includes the tag.

If the kernel does not report the tag's TPID, an 802.1ad tag comes back as 802.1Q. Turn restoration off with `.restore_vlan(false)` if you want the frame as the kernel delivered it. On macOS and FreeBSD, BPF delivers tags in place, so nothing needs restoring.

## When the link goes down

If the link goes down or the interface is removed, `recv` and `try_recv` return an error naming the interface (`ENETDOWN`), once, after the frames that came before it. This holds whether you wait or only poll. Once the link is up again, frames arrive on the same socket. A removed interface stays gone for that socket, even if one with the same name comes back, so open a new socket for it.

Timeouts never overflow: `recv(Some(Duration::MAX))` waits as long as `recv(None)`.

## Drops

When frames arrive faster than you read them, the ring or buffer fills and the kernel drops what does not fit. `stats()` reports it:

```rust
let s = sock.stats()?;
if s.dropped > 0 {
    eprintln!("{} of {} frames dropped", s.dropped, s.received + s.dropped);
}
```

The counters are totals since the socket opened, and mean the same on every platform. `received` counts frames that passed the filter and reached the socket (on macOS and FreeBSD, once rawether has read them from the device), and `dropped` counts those that passed the filter and found no room. To drop less, enlarge the ring, read on a dedicated thread or on several, or filter more tightly.

Frames lost before the socket, in the NIC's queues or the kernel's per-CPU backlog, are not in `stats()`. Look at `ethtool -S` and `/proc/net/softnet_stat` for those.
