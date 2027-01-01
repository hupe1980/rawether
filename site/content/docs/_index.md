+++
title = "rawether documentation"
description = "Guides for raw Ethernet in Rust with rawether: filter, receive, timestamp and send frames on Linux, macOS and FreeBSD, with tokio or threads."
sort_by = "weight"
template = "docs.html"
page_template = "doc.html"

[extra]
seo_title = "Raw Ethernet in Rust: documentation · rawether"
+++

rawether is a Rust library for **raw layer-2 Ethernet I/O**. You open a `Socket` on a named interface and choose which frames reach it. You then receive whole frames, starting at the destination MAC address, and send frames you built yourself. rawether uses the kernel's own mechanisms for this: AF_PACKET on Linux, BPF devices on macOS and FreeBSD.

The [API reference](https://docs.rs/rawether) on docs.rs describes every type and method.

## How it works

1. **Configure.** `Config::new("eth0")` describes the socket: a filter, multicast groups, the receive path, timestamping, send options.
2. **Open.** `Config::open` needs `CAP_NET_RAW` on Linux and `/dev/bpf*` access on macOS and FreeBSD. The filter is in place before the socket is bound, so nothing unwanted is ever queued.
3. **Drop the privilege.** `drop_capabilities()` sheds `CAP_NET_RAW`. The open socket keeps working.
4. **Receive and send.** `recv` hands out a `Packet` borrowed from the ring or buffer; `send`, `send_batch`, `send_at` and `send_batch_at` take frames as byte slices.
