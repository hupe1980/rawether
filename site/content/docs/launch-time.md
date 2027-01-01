+++
title = "Launch-time transmission (TSN)"
description = "Send Ethernet frames at a set time from Rust on Linux: SO_TXTIME with the etf, taprio and fq qdiscs, one launch time per frame, missed deadlines counted."
weight = 70

[extra]
seo_title = "SO_TXTIME in Rust: launch times for TSN · rawether"
group = "Guides"
+++

With **`SO_TXTIME`**, each frame carries a launch time, and a queueing discipline (qdisc) holds it until then, in software or by programming the NIC. Time-Sensitive Networking (TSN) uses this to place frames in time slots, such as a stream with one frame every 250 µs.

Launch time is Linux-only, from 4.19 (with `fq`: 4.20). On macOS and FreeBSD, opening a socket with `tx_time` fails with `Unsupported`.

## 1. Install a qdisc that honours launch times

Without one, the kernel ignores the launch time and the frame leaves at once. Which clock to use depends on the qdisc:

| Qdisc | Clocks | What it does |
|---|---|---|
| `etf` | `Tai` only | Holds each frame until `delta` before its launch time, in order of launch time. Refuses a time that is past. With `offload`, the NIC launches it |
| `taprio` in txtime-assisted mode | `Tai` only | A gate schedule on top of `etf` |
| `fq` | `Monotonic`; from Linux 7.2 also `Tai` and `Realtime` | Treats the launch time as a pacing time, at most 10 s ahead: simple, software only |

For a single-queue interface (or for testing on a veth pair):

```sh
sudo tc qdisc replace dev eth0 root etf clockid CLOCK_TAI delta 200000
```

`delta` is how many nanoseconds before its launch time the qdisc releases a frame to the driver. Set it to cover the driver's own latency. For a multi-queue NIC, put `etf` under `mqprio` on the queue your socket's priority maps to, and add `offload` if the NIC can launch frames in hardware:

```sh
sudo tc qdisc replace dev eth0 parent root handle 100 mqprio num_tc 3 \
    map 2 2 1 0 2 2 2 2 2 2 2 2 2 2 2 2 queues 1@0 1@1 2@2 hw 0
sudo tc qdisc replace dev eth0 parent 100:1 etf clockid CLOCK_TAI delta 200000 offload
```

## 2. Open the socket with `tx_time`

```rust
use rawether::{Clock, Config, TxTime};

let sock = Config::new("eth0")
    .priority(3) // the traffic class mqprio maps to the etf queue
    .tx_time(TxTime::default())
    .open()?;
```

`TxTime::default()` is `Clock::Tai`, exact launch times, and error reporting on. The fields:

| Field | Meaning |
|---|---|
| `clock` | The clock launch times are on: `Tai`, `Monotonic` or `Realtime`. One the qdisc accepts; see the table above |
| `deadline` | `SOF_TXTIME_DEADLINE_MODE`: the time is a latest-by deadline, and the qdisc may send earlier |
| `report_errors` | `SOF_TXTIME_REPORT_ERRORS`: frames the qdisc drops are reported on the error queue |

## 3. Send with a launch time

```rust
use std::time::Duration;

let now = rawether::clock_now(Clock::Tai)?;
let launch = now + Duration::from_micros(500);
sock.send_at(&frame, launch.as_nanos() as u64)?;
```

`send_at` takes nanoseconds on the configured clock. `clock_now` reads that clock, so schedules can be computed from it. Calling `send_at` on a socket opened without `tx_time` is refused with `InvalidInput`.

To schedule several frames at once, give `send_batch_at` a launch time for each. It takes as few system calls as `send_batch`:

```rust
// The next millisecond of a stream with one frame every 250 µs, 1 ms ahead.
let start = (rawether::clock_now(Clock::Tai)? + Duration::from_millis(1)).as_nanos() as u64;
let cycle: [(&[u8], u64); 4] = std::array::from_fn(|k| (&frames[k][..], start + k as u64 * 250_000));
let sent = sock.send_batch_at(&cycle)?;
```

It returns how many frames the kernel accepted, counted from the first. With `etf`, a launch time that is refused ends the batch there; send the rest again with later times.

`CLOCK_TAI` differs from `CLOCK_REALTIME` by the TAI–UTC offset, which the kernel only knows once something sets it (`ptp4l`/`phc2sys`, or chrony with `leapsectz`). Until then the two clocks read the same, which is fine for local scheduling, but not for agreeing on times with other hosts.

## 4. Count what missed its slot

`etf` refuses a frame whose launch time is already past, or on another clock, at once: `send_at` returns `ENOBUFS`, and the notice counts as `invalid`. A frame accepted but dequeued too late to make its slot is dropped later and counts as `missed`. With `report_errors`, `tx_errors()` drains both:

```rust
let errors = sock.tx_errors()?;
if errors.dropped() > 0 {
    eprintln!("{} missed their launch time, {} had invalid parameters", errors.missed, errors.invalid);
}
```

The counts cover the notices since the last call, and only launch-time notices are counted. Check it periodically: a growing number means the schedule is too tight for the `delta`, or the sender is falling behind.

## Things that break launch times

- **`qdisc_bypass(true)`.** It skips the qdisc that holds the frames, so `open` refuses it together with `tx_time`.
- **A priority that maps to a queue without `etf`.** The frame is then sent at once.
- **A clock the qdisc does not take**, such as `Monotonic` with `etf`. `etf` refuses every send and counts the frames as `invalid`. `fq` before Linux 7.2 drops frames timed on `Tai` or `Realtime` as too far ahead, and **reports nothing** to the sender: `tc -s qdisc show dev eth0` counts them as `horizon_drops`.
