+++
title = "Linux"
description = "rawether on Linux: which kernel version and capability each AF_PACKET feature needs, the socket options it uses, containers, locked memory and GRO."
weight = 90

[extra]
seo_title = "AF_PACKET sockets in Rust on Linux · rawether"
group = "Platforms"
+++

On Linux, a rawether socket is an `AF_PACKET`, `SOCK_RAW` socket bound to one interface.

## Requirements

| Feature | Needs |
|---|---|
| Opening a socket | `CAP_NET_RAW` |
| Block ring (TPACKET_V3) | Linux 3.2; the frame ring (TPACKET_V2) is older |
| Own transmissions filtered in the kernel (`PACKET_IGNORE_OUTGOING`) | Linux 4.20; older kernels filter by packet type on receive |
| Launch time (`SO_TXTIME`) | Linux 4.19, and a [qdisc](@/docs/launch-time.md) that honours it |
| Hardware timestamps | A NIC that supports them; `CAP_NET_ADMIN` only if it stamps nothing yet |
| Exact transmit timestamp ids (`SCM_TS_OPT_ID`) | Linux 6.13; older kernels number frames themselves |

The test suite passes on Linux 5.4, 5.15, 6.6 and 7.3. Minimum versions below 5.4 come from the kernel's documentation.

## Kernel facilities by feature

| rawether | Linux |
|---|---|
| `Config::ethertypes`, `Filter::Bpf` | `SO_ATTACH_FILTER` (classic BPF), attached before `bind` |
| `RxMode::Auto`, `RxMode::FrameRing` | `PACKET_VERSION` = `TPACKET_V2`, `PACKET_COPY_THRESH` for frames larger than a slot, `PACKET_RESERVE`, `PACKET_RX_RING`, `mmap` (`MAP_LOCKED` where allowed) |
| `RxMode::BlockRing` | `PACKET_VERSION` = `TPACKET_V3`, otherwise as above |
| `fanout` | `PACKET_FANOUT`, optionally with `PACKET_FANOUT_FLAG_ROLLOVER` |
| `buffer_size` | `SO_RCVBUFFORCE`, or `SO_RCVBUF` without `CAP_NET_ADMIN` |
| `RxMode::Plain` | `recvmsg` with `PACKET_AUXDATA` and `SCM_TIMESTAMPING` control messages |
| `join`, `all_multicast`, `promiscuous` | `PACKET_ADD_MEMBERSHIP` with `PACKET_MR_MULTICAST`, `_ALLMULTI`, `_PROMISC` |
| `Timestamping` | `SO_TIMESTAMPING`; `SIOCGHWTSTAMP` first, `SIOCSHWTSTAMP` only to widen a NIC that stamps nothing |
| `priority` | `SO_PRIORITY` |
| `qdisc_bypass` | `PACKET_QDISC_BYPASS` |
| `tx_time`, `send_at`, `send_batch_at`, `tx_errors` | `SO_TXTIME`, `SCM_TXTIME`, `MSG_ERRQUEUE` |
| `tx_timestamping`, `tx_timestamp`, `next_tx_id` | `SOF_TIMESTAMPING_TX_*` with `OPT_ID` and `OPT_TSONLY`, `SCM_TS_OPT_ID`, `MSG_ERRQUEUE` |
| `timestamp_info` | `SIOCETHTOOL` / `ETHTOOL_GET_TS_INFO`, unprivileged |
| `send_batch` | `sendmmsg` |
| `stats` | `PACKET_STATISTICS` |
| `drop_capabilities` | `PR_CAP_AMBIENT`, `PR_CAPBSET_DROP`, `capset`, `PR_SET_NO_NEW_PRIVS`, then a check of every thread in `/proc/self/task` |

Memberships taken through `PACKET_ADD_MEMBERSHIP` belong to the socket. The kernel counts them per interface and removes them when the last socket that asked closes, so promiscuous mode does not outlive your program.

## Containers

A container needs `CAP_NET_RAW` and an interface to bind to:

```sh
docker run --cap-add NET_RAW --network host …          # the host's interfaces
docker run --cap-add NET_RAW --cap-add NET_ADMIN …       # plus hardware timestamps
```

Docker's default capability set includes `NET_RAW`, but many hardened runtimes and Kubernetes policies drop it. Add it explicitly rather than running privileged. Inside the container's own network namespace, rawether sees the container's interfaces (typically one end of a veth pair).

## Locked memory

The default ring is 8 MiB per socket (the block ring: 4 MiB). rawether asks for it to be locked into memory (`MAP_LOCKED`) so that frames are never paged out. If `RLIMIT_MEMLOCK` is too low it maps the ring normally, which works the same, and only risks page faults under memory pressure. Raise the limit (`ulimit -l`, or `LimitMEMLOCK=` in a systemd unit) if you open many sockets or large rings.

## Merged frames (GRO)

Many drivers merge consecutive TCP or UDP frames of one flow into a large one before a packet socket sees them (generic receive offload). Protocols below IP are not merged. If you capture IP traffic and need the frames as they were on the wire, turn it off on the interface: `ethtool -K eth0 gro off lro off`.

## VLAN sub-interfaces

You can bind to a VLAN sub-interface such as `eth0.100`. The kernel then removes and adds the tag for you. Bind to the parent `eth0` instead to see every VLAN with its tag, which rawether puts back in place.
