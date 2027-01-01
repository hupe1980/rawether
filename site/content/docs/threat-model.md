+++
title = "Threat model"
description = "What rawether defends against: hostile frames, the ring shared with the kernel, a kept CAP_NET_RAW privilege and silent drops. What it trusts and leaves out."
weight = 110

[extra]
seo_title = "Threat model for raw Ethernet sockets · rawether"
group = "Security"
+++

A raw socket can read and forge any traffic on the link, shares memory with the kernel, and hands bytes from an **unauthenticated network** to your code. This page summarises how rawether handles that. [**THREAT_MODEL.md**](https://github.com/hupe1980/rawether/blob/main/THREAT_MODEL.md), also [on docs.rs](https://docs.rs/rawether/latest/rawether/threat_model/index.html), is authoritative and names the test behind every claim.

## Adversary

Anyone who can put frames on the link the socket is bound to. Layer 2 has no sender identity: any frame can claim any source address, any EtherType and any VLAN.

## Assets

- **Your process's memory safety.** The receive ring is memory the kernel writes.
- **The raw-socket privilege.** Whoever holds it can read and forge traffic on the link.
- **The frames delivered:** their bytes, lengths and timestamps.
- **Other hosts' traffic** on the segment.

## Trusted

The kernel and its drivers. Even so, rawether does not let inconsistent ring metadata make it read outside the mapping.

## Classes

| Id | Threat | Defence | Status |
|---|---|---|---|
| T-01 | Ring offsets pointing outside the mapping | A block is read only once handed over, with acquire ordering. Every offset and length is checked before a slice is formed, and an inconsistent block is skipped | mitigated |
| T-02 | Using a frame after its memory goes back to the kernel | `Packet` borrows the socket; the next receive releases the block. Enforced by the compiler | mitigated |
| T-03 | Hostile frame shapes: truncated, oversized, crafted tags | VLAN re-insertion, length reporting and the header view `p.frame()` are total. Wire and captured lengths are separate, truncation is flagged, and a frame too short for its header has no view | mitigated |
| T-04 | Frames the filter should have excluded | Socket created with protocol 0, filter attached, then bound. `Program::new` refuses what the kernel refuses, and `Program::run` computes what it computes | mitigated |
| T-05 | The privilege kept while parsing untrusted frames | `drop_capabilities()` clears every capability set, empties the bounding set where it may, sets `no_new_privs`, and refuses while any other thread still holds a capability | mitigated (Linux) |
| T-06 | The socket inherited by a program you execute | Every descriptor is close-on-exec | mitigated |
| T-07 | Other hosts' traffic exposed by default | Promiscuous and all-multicast modes are off unless requested | mitigated |
| T-08 | A flood that fills the ring unnoticed | Bounded ring and buffers; the kernel's drop counter is readable through `stats()` | detected |
| T-09 | Launch-time frames held, dropped or sent at another frame's time, silently | `send_at` and `send_batch_at` refuse without `tx_time`; each frame of a batch has its own time; dropped frames are counted by `tx_errors()` | detected |
| T-10 | A forged group source address turning a responder into a reply storm | `Frame::reply` refuses to answer a multicast or broadcast source | mitigated |
| T-11 | Earlier frame bytes leaking into the padding of a frame built in a reused buffer | `FrameBuilder` replaces the buffer's contents and pads with zeros | mitigated |
| T-12 | The NIC's device-wide timestamp configuration changed under other programs such as `ptp4l` | Read first, never lowered, never written blind | mitigated (Linux) |
| T-13 | BPF read-buffer records misparsed (macOS and FreeBSD lay them out differently) | Parsed field by field at each platform's offsets, bounded by the buffer | mitigated (macOS, FreeBSD) |
| T-14 | A control message shorter than what is read from it | Truncated buffers ignored; each message checked to hold its payload | mitigated (Linux) |
| T-15 | A lost link or removed interface that goes unnoticed, or makes a receive spin | `recv` returns the socket's error, and so does a receive that only polls | mitigated |
| T-16 | A transmit timestamp attributed to the wrong frame | Each frame's id is passed to the kernel (Linux 6.13+); unread timestamps are bounded and their loss counted | mitigated (Linux 6.13+) |
| T-17 | Frames delivered twice, or unfiltered, while a group of sockets forms | A socket stays closed until it has joined | mitigated (Linux) |
| T-18 | The copy of an oversized frame delivered for another frame, or a frame cut silently | The copy is taken with its own slot; a cut frame is marked truncated | mitigated (Linux) |
| T-19 | Options that defeat each other accepted silently | Refused before any system call, naming both | mitigated |

"Detected" means rawether cannot prevent the loss, but it makes sure you can see it.

## Out of scope

- **Frame authenticity.** rawether delivers what arrived. Authenticating it is the protocol's job: MACsec, IEC 62351-6, PTP authentication TLVs.
- **The user id.** `drop_capabilities()` sheds capabilities, not uid 0. A process started as root keeps root's file access, so grant `CAP_NET_RAW` to the binary instead.
- **Frames lost before the socket**, in the NIC or the kernel's per-CPU backlog.
- **Kernel and driver defects**, and the accuracy of hardware timestamps.

## Deploying safely

1. Grant `CAP_NET_RAW` to the binary (`setcap cap_net_raw+ep`), or add only that capability to a container. Do not run as root or privileged.
2. Open every socket, then call `drop_capabilities()` before spawning threads, building an async runtime or reading the first frame.
3. Filter on the EtherTypes you use and leave promiscuous mode off, so the kernel discards everything else.
4. Treat each frame as untrusted input. Read the header through `p.frame()` rather than indexing, check `is_truncated()`, and use `get(..)` rather than `[..]` when you parse the payload.
5. Watch `stats().dropped`, and `tx_errors()` with launch times, if a lost frame matters.
6. Fuzz and test your own frame parsers; `Frame::new` and `bpf::Program::run` work on plain byte slices.

## Reporting a vulnerability

Report it **privately** through GitHub's [private vulnerability reporting](https://github.com/hupe1980/rawether/security/advisories/new). Do not open a public issue. Include the OS and version (kernel release or macOS build), the rawether version, the configuration, and the smallest program and frames that show the problem. See the [security policy](https://github.com/hupe1980/rawether/blob/main/SECURITY.md).
