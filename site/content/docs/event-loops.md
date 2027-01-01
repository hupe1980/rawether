+++
title = "Event loops and async"
description = "Drive a raw Ethernet socket from tokio, mio, epoll or poll in Rust: non-blocking receive through AsFd, with no async dependency in the crate."
weight = 80

[extra]
seo_title = "Raw Ethernet sockets with tokio, mio and poll · rawether"
group = "Guides"
+++

rawether has no async runtime dependency. A `Socket` is a file descriptor that becomes readable when frames are waiting, so any event loop can drive it: `poll`, `epoll`, `kqueue`, mio or tokio.

## The pattern

1. Open the socket with `.nonblocking(true)`, or call `set_nonblocking(true)` later.
2. Register `sock.as_fd()` (or `as_raw_fd()`) for readability.
3. When it is readable, call `try_recv()` until it returns `Ok(None)`.
4. Wait again.

`try_recv` also reports a lost link: once the frames that came before it are read, it returns an error naming the interface, so a loop that only polls learns of it too.

Step 3 matters with edge-triggered loops (epoll in `EPOLLET` mode, mio, tokio): you are woken once per change, not once per frame, so drain everything that is waiting.

## tokio

```rust
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let sock = rawether::Config::new("eth0").ethertypes([rawether::EtherType::PTP]).nonblocking(true).open()?;
    rawether::drop_capabilities()?;
    // SAFETY: a `Socket` owns its descriptor until it is dropped, and `as_raw_fd`
    // always returns that one.
    let mut sock = unsafe { AsyncFd::register_with_interest(sock, Interest::READABLE) }?;

    loop {
        let mut ready = sock.readable_mut().await?;
        // Drain everything that is waiting, then wait for the next wake-up.
        while let Some(p) = ready.get_inner_mut().try_recv()? {
            println!("{} octets, {:?}", p.data().len(), p.timestamp());
        }
        ready.clear_ready();
    }
}
```

This needs tokio's `net` and `rt` features. Each `Packet` borrows the socket only inside the `while let` body, so the borrow checker keeps you from holding a frame across an `.await`. Sending needs only `&Socket`, so `ready.get_inner().send(&frame)` works while you hold the guard.

## A dedicated thread

For the lowest latency, a blocking receive on its own thread is often simplest. It wakes when a frame arrives:

```rust
std::thread::spawn(move || -> std::io::Result<()> {
    loop {
        if let Some(p) = sock.recv(None)? {
            handle(p.data());
        }
    }
});
```

`Socket` is `Send`, so it can move to that thread. It is not `Sync`, on any platform: one thread owns a socket. To receive on several threads, open a socket for each and let them [share the interface](@/docs/receiving.md#several-sockets-one-interface).

On Linux, call `drop_capabilities()` before spawning threads: capabilities are per thread, so it refuses while another thread exists. A multi-threaded tokio runtime starts its workers when it is built, so open the sockets and drop the privilege in a plain `fn main` first, then build the runtime (`tokio::runtime::Runtime::new()`) and move the sockets in. The `current_thread` example above starts no threads, so it can drop inside.

## Ring readiness

By default the descriptor becomes readable as soon as a frame is in the ring. With the block ring (`RxMode::throughput()`), it becomes readable when the kernel hands over a block: a burst arrives as a few full blocks, many frames per wake-up, and a lone frame wakes you after the block timeout, `retire_ms`, a millisecond at least.
