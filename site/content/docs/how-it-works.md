+++
title = "How it works"
description = "What happens when rawether opens a raw Ethernet socket: the filter before bind, the AF_PACKET rings shared with the kernel, borrowed packets, no allocation."
weight = 20

[extra]
seo_title = "How AF_PACKET receive rings work · rawether"
group = "Start"
+++

## Layer 2 in one paragraph

An Ethernet frame is a destination MAC address (6 octets), a source MAC address (6), an EtherType (2) and a payload. Optional VLAN tags (4 octets each, TPID `0x8100` for 802.1Q or `0x88a8` for 802.1ad) sit before the EtherType. The NIC adds the frame check sequence on transmit and removes it on receive. Normal sockets work above this, at IP or above. A raw socket works on the frames themselves, and that is what protocols such as PTP, LLDP or PROFINET need, because they have no IP header.

## Opening a socket

On Linux, `Socket::open` follows an order chosen so that no frame slips past the filter:

1. **Create the socket with protocol 0.** An AF_PACKET socket with protocol 0 receives nothing until it is bound.
2. **Attach the filter.** The EtherType set is compiled to classic BPF and attached with `SO_ATTACH_FILTER`.
3. **Set up the ring.** `PACKET_VERSION` (TPACKET_V2 for the frame ring, V3 for the block ring), head-room for VLAN tags, `PACKET_RX_RING`, then `mmap`. If the kernel refuses, `RxMode::Auto` uses the plain path; a ring you named fails.
4. **Bind to the interface.** Only now do frames start arriving, all of them already filtered. A socket that joins a [group](@/docs/receiving.md#several-sockets-one-interface) is bound behind a filter that rejects everything, joins, and only then gets its own filter, so it never receives a frame another member also gets.
5. **Join groups and modes.** Multicast membership, all-multicast and promiscuous mode, if requested.
6. **Socket options.** Timestamping, `SO_PRIORITY`, qdisc bypass, `SO_TXTIME`, non-blocking mode.

Every descriptor is created close-on-exec, so a program you `exec` never inherits the socket.

On macOS and FreeBSD, the sequence opens a free `/dev/bpf*` device, sets the buffer size, attaches it to the interface, and installs the filter with `BIOCSETF`, which also discards anything buffered before it.

## The receive rings

A ring is a region of memory shared between the kernel and your process. The kernel writes frames into it and hands them over by setting a status word; rawether reads them in place and hands the memory back. There are two kinds.

The **frame ring** (TPACKET_V2, the default) is an array of slots, one per frame. Each is handed over as soon as its frame is in it:

```text
 slot 0    slot 1    slot 2    slot 3        slot 4095
┌────────┐┌────────┐┌────────┐┌────────┐    ┌────────┐
│ frame  ││ frame  ││(kernel ││ (free) │ …  │ (free) │
│        ││        ││ fills) ││        │    │        │
└────────┘└────────┘└────────┘└────────┘    └────────┘
  yours     yours     kernel    kernel        kernel
```

A frame that does not fit its slot is cut there, and the kernel queues a whole copy in the socket's receive buffer. rawether reads that copy when it reaches the slot, so the frame arrives whole and in order.

The **block ring** (TPACKET_V3, `RxMode::throughput()`) is split into larger blocks. The kernel packs frames into a block, one after another, and hands over the block when it is full, or after `retire_ms` (1 ms by default). That is less work per frame and more delay.

Every offset and length the kernel writes is checked against the slot or block before a slice is formed. If the metadata does not hold together, rawether skips the slot or block rather than trusting it.

## Borrowed packets

`recv` returns `Packet<'_>`, which borrows the socket mutably. The next `recv` is what returns the memory to the kernel, and it cannot be called while a packet is alive:

```rust
let first = sock.recv(None)?;
let second = sock.recv(None)?; // error[E0499]: `sock` is still borrowed by `first`
```

So a packet can never point into memory the kernel is writing again. If you need a frame beyond the next receive, copy it: `p.data().to_vec()`.

## No allocation in the steady state

The ring, the plain-path buffer and the control-message buffers are allocated when the socket opens. After that, receiving, filtering, VLAN re-insertion and sending allocate nothing. The test suite checks this with a counting global allocator on every receive path.

## Errors

Every fallible call returns `std::io::Result`. The error kinds you can act on are used consistently:

| Kind | Meaning |
|---|---|
| `NotFound` | No interface by that name, or no free BPF device |
| `PermissionDenied` | Missing `CAP_NET_RAW` or `/dev/bpf*` access; the message says which |
| `InvalidInput` | A configuration or frame that cannot work: a bad name, a unicast "group", an impossible ring geometry, a frame shorter than 14 octets, `send_at` without `tx_time`, `tx_time` together with `qdisc_bypass` |
| `NetworkDown` and others | The link went down or the interface disappeared while you waited; the message names the interface. Reported once, after the frames that came before |
| `Unsupported` | A feature the platform lacks, such as launch time on macOS, or any socket on Windows |

A send the system refuses returns the system's own error, so `raw_os_error()` tells `ENOBUFS` (a full queue) from `ENETDOWN` (no link) or `EMSGSIZE` (larger than the MTU).

A configuration is checked before any system call, so a mistake costs nothing and leaves nothing half-open.
