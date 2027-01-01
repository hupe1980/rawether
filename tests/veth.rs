//! Kernel behaviour on a real veth pair (Linux).
//!
//! Skips unless `RAWETHER_TEST_IFACE` and `RAWETHER_TEST_PEER` name the two ends of a veth pair
//! and the process has `CAP_NET_RAW` (and `CAP_NET_ADMIN` for the launch-time test).
//! `scripts/veth-test.sh` sets that up, natively with sudo or in Docker. `RAWETHER_RX=block` or `plain`
//! runs the whole suite on the block ring or the plain path instead of the default, the frame ring.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rawether::{
    Config, EtherType, FrameBuilder, MacAddr, RxMode, RxPath, Socket, TagKind, TimestampSource, VlanTag,
};

/// Counts allocations so the steady-state loop can be shown to make none.
struct Counting;
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

// SAFETY: forwards every call to the system allocator unchanged and only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// A local experimental EtherType (IEEE 802 "Local Experimental Ethertype 1"), and a second one.
const TYPE_A: EtherType = EtherType::LOCAL_EXPERIMENTAL_1;
const TYPE_B: EtherType = EtherType::LOCAL_EXPERIMENTAL_2;

fn pair() -> Option<(String, String)> {
    Some((std::env::var("RAWETHER_TEST_IFACE").ok()?, std::env::var("RAWETHER_TEST_PEER").ok()?))
}

fn rx_mode() -> RxMode {
    match std::env::var("RAWETHER_RX").as_deref() {
        Ok("block") => RxMode::throughput(),
        Ok("plain") => RxMode::Plain,
        _ => RxMode::Auto,
    }
}

fn expected_path() -> RxPath {
    match rx_mode() {
        RxMode::BlockRing(_) => RxPath::BlockRing,
        RxMode::Plain => RxPath::Plain,
        _ => RxPath::FrameRing,
    }
}

fn frame(dst: MacAddr, src: MacAddr, ethertype: EtherType, vlan: Option<u16>, seq: u32) -> Vec<u8> {
    let mut b = FrameBuilder::new(dst, src, ethertype);
    if let Some(tci) = vlan {
        b = b.vlan(VlanTag::from_tci(TagKind::Customer, tci));
    }
    let mut f = Vec::with_capacity(64);
    b.write(&mut f, &seq.to_be_bytes());
    f
}

fn rx(peer: &str, types: &[EtherType]) -> Socket {
    Config::new(peer).ethertypes(types).rx_mode(rx_mode()).open().unwrap()
}

fn tx(iface: &str) -> Socket {
    Config::new(iface).ethertypes([0xffffu16]).rx_mode(RxMode::Plain).open().unwrap()
}

/// Threat model T-03, T-04: filtered in the kernel, tags as on the wire, lengths reported.
#[test]
fn only_the_chosen_ethertypes_arrive_tagged_or_not_each_with_a_timestamp() {
    let Some((iface, peer)) = pair() else { return };
    let mut r = rx(&peer, &[TYPE_A]);
    assert_eq!(r.rx_path(), expected_path());
    let t = tx(&iface);
    let (dst, src) = (r.mac_address(), t.mac_address());
    t.send(&frame(dst, src, TYPE_B, None, 1)).unwrap();
    t.send(&frame(dst, src, TYPE_A, None, 2)).unwrap();
    t.send(&frame(dst, src, TYPE_A, Some(0x6005), 3)).unwrap();

    let p = r.recv(Some(Duration::from_secs(2))).unwrap().expect("untagged frame");
    assert_eq!(&p.data()[12..14], &TYPE_A.0.to_be_bytes());
    assert_eq!(&p.data()[14..18], &2u32.to_be_bytes(), "the frame of the other type was filtered out");
    let ts = p.timestamp().expect("a timestamp");
    // The kernel's stamp, or — for the first frames after a socket enables timestamping, which
    // the kernel switches on lazily — rawether's own read, labelled as such.
    assert!(matches!(ts.source, TimestampSource::Software | TimestampSource::User), "{ts:?}");
    assert!(ts.secs > 1_600_000_000, "a realtime clock reading");

    let p = r.recv(Some(Duration::from_secs(2))).unwrap().expect("tagged frame");
    assert_eq!(&p.data()[12..14], &0x8100u16.to_be_bytes(), "the tag is where it was on the wire");
    assert_eq!(&p.data()[14..16], &0x6005u16.to_be_bytes());
    assert_eq!(&p.data()[16..18], &TYPE_A.0.to_be_bytes());
    // The view reports the tag even when the driver stripped it
    // and rawether put it back.
    let f = p.frame().expect("a whole header");
    assert_eq!((f.source(), f.destination(), f.ethertype()), (src, dst, TYPE_A));
    assert_eq!(f.vlan_tags(), &[VlanTag::from_tci(TagKind::Customer, 0x6005)]);
    assert_eq!((f.vlan_tags()[0].pcp(), f.vlan_tags()[0].vid()), (3, 5));
    assert_eq!(&f.payload()[..4], &3u32.to_be_bytes());
    assert_eq!(p.original_len(), p.data().len());
    assert!(r.recv(Some(Duration::from_millis(100))).unwrap().is_none());
}

#[test]
fn a_receive_times_out_and_a_nonblocking_one_returns_at_once() {
    let Some((_, peer)) = pair() else { return };
    let mut r = rx(&peer, &[EtherType(0x88b7)]);
    let start = Instant::now();
    assert!(r.recv(Some(Duration::from_millis(50))).unwrap().is_none());
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(45) && took < Duration::from_secs(1), "{took:?}");
    r.set_nonblocking(true).unwrap();
    let start = Instant::now();
    assert!(r.try_recv().unwrap().is_none());
    assert!(r.recv(None).unwrap().is_none(), "non-blocking ignores an unbounded wait");
    assert!(start.elapsed() < Duration::from_millis(20));
}

#[test]
fn a_multicast_group_is_joined_on_the_interface() {
    let Some((_, peer)) = pair() else { return };
    let group: MacAddr = "01:80:c2:00:00:0e".parse().unwrap();
    let _s = Config::new(&peer).ethertypes([0x88ccu16]).join(group).open().unwrap();
    let table = std::fs::read_to_string("/proc/net/dev_mcast").unwrap();
    let hex = group.to_string().replace(':', "");
    assert!(table.lines().any(|l| l.contains(&peer) && l.contains(&hex)), "{table}");
}

/// Threat model T-08: every frame received or counted as dropped.
#[test]
fn a_hundred_thousand_frames_are_received_or_counted_as_dropped() {
    const N: u32 = 100_000;
    let Some((iface, peer)) = pair() else { return };
    let mut r = rx(&peer, &[TYPE_B]);
    let t = tx(&iface);
    let (dst, src) = (r.mac_address(), t.mac_address());
    let receiver = std::thread::spawn(move || {
        let mut got = 0u64;
        while r.recv(Some(Duration::from_millis(500))).unwrap().is_some() {
            got += 1;
        }
        let stats = r.stats().unwrap();
        (got, stats)
    });
    let frames: Vec<Vec<u8>> = (0..256).map(|k| frame(dst, src, TYPE_B, None, k)).collect();
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let mut sent = 0u32;
    while sent < N {
        let n = refs.len().min((N - sent) as usize);
        sent += t.send_batch(&refs[..n]).unwrap() as u32;
        // veth hands frames to the peer's per-CPU backlog, which drops beyond
        // `netdev_max_backlog` without any socket seeing it; pacing keeps that queue short so
        // the socket's own counters account for every frame.
        std::thread::sleep(Duration::from_micros(500));
    }
    let (got, stats) = receiver.join().unwrap();
    assert_eq!(got + stats.dropped, u64::from(N), "received {got}, dropped {}", stats.dropped);
    assert_eq!(stats.received, got);
}

/// Threat model T-03.
///
/// A filter that keeps fewer octets than the frame has marks the frame truncated, and the
/// wire length is still the frame's own — on the ring and on the plain path.
#[test]
fn a_short_snap_length_marks_the_frame_truncated_with_its_wire_length() {
    use rawether::bpf::{Insn, Program, op};
    let Some((iface, peer)) = pair() else { return };
    let keep_20 = Program::new(vec![
        Insn::new(op::LD | op::H | op::ABS, 0, 0, 12),
        Insn::new(op::JMP | op::JEQ | op::K, 0, 1, u32::from(TYPE_A.0)),
        Insn::new(op::RET | op::K, 0, 0, 20),
        Insn::new(op::RET | op::K, 0, 0, 0),
    ])
    .unwrap();
    let mut r = Config::new(&peer).filter(rawether::Filter::Bpf(keep_20)).rx_mode(rx_mode()).open().unwrap();
    let t = tx(&iface);
    t.send(&frame(r.mac_address(), t.mac_address(), TYPE_A, None, 1)).unwrap();
    let p = r.recv(Some(Duration::from_secs(2))).unwrap().expect("the frame");
    assert_eq!((p.data().len(), p.original_len()), (20, 60));
    assert!(p.is_truncated());
}

/// Threat model T-08.
///
/// Sparse traffic is kept too. At a low rate the kernel retires a block per frame, so
/// the ring must have enough blocks to hold frames that arrive while the reader is busy.
#[test]
fn sparse_frames_wait_in_the_ring_while_the_reader_is_busy() {
    let Some((iface, peer)) = pair() else { return };
    let mut r = rx(&peer, &[TYPE_A]);
    let t = tx(&iface);
    for k in 0..50 {
        t.send(&frame(r.mac_address(), t.mac_address(), TYPE_A, None, k)).unwrap();
        std::thread::sleep(Duration::from_millis(3));
    }
    let mut got = 0;
    while r.recv(Some(Duration::from_millis(200))).unwrap().is_some() {
        got += 1;
    }
    assert_eq!(got, 50, "dropped {}", r.stats().unwrap().dropped);
}

/// How many nanoseconds early the tests' `etf` releases a frame. It drops one that it reaches after
/// its launch time, so this is how long a loaded machine may keep it waiting.
const ETF_EARLY: u64 = 50_000_000;

/// `etf` with that margin.
fn etf() -> String {
    format!("etf clockid CLOCK_TAI delta {ETF_EARLY}")
}

/// A queueing discipline on an interface, removed on drop.
struct Qdisc<'a>(&'a str);

impl<'a> Qdisc<'a> {
    /// Put the discipline `args` describe on `iface`. `None` when the kernel does not have it; CI's
    /// has every one and sets `RAWETHER_REQUIRE_ETF`, so that nothing skips there.
    fn new(iface: &'a str, args: &str) -> Option<Qdisc<'a>> {
        let ok = std::process::Command::new("tc")
            .args(["qdisc", "replace", "dev", iface, "root"])
            .args(args.split(' '))
            .status()
            .is_ok_and(|s| s.success());
        assert!(
            ok || std::env::var_os("RAWETHER_REQUIRE_ETF").is_none(),
            "no qdisc {args}, but RAWETHER_REQUIRE_ETF is set"
        );
        if !ok {
            eprintln!("skipping the launch times of {args}: the kernel has no such qdisc");
        }
        ok.then(|| Qdisc(iface))
    }
}

impl Drop for Qdisc<'_> {
    fn drop(&mut self) {
        let _ = std::process::Command::new("tc").args(["qdisc", "del", "dev", self.0, "root"]).status();
    }
}

/// Threat model T-09: launch time is opt-in and its drops are reported.
#[test]
fn launch_time_needs_configuration_and_a_qdisc_that_honours_it() {
    let Some((iface, peer)) = pair() else { return };
    let t = tx(&iface);
    let f = frame(MacAddr::BROADCAST, t.mac_address(), TYPE_A, None, 9);
    assert_eq!(t.send_at(&f, 0).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);

    // Removed even if an assertion fails: etf refuses untimed frames, which would break every later
    // test on this interface.
    let Some(_etf) = Qdisc::new(&iface, &etf()) else { return };
    let mut r = rx(&peer, &[TYPE_A]);
    let mut timed = Config::new(&iface)
        .ethertypes([0xffffu16])
        .rx_mode(RxMode::Plain)
        .tx_time(rawether::TxTime::default())
        .open()
        .unwrap();
    let now = rawether::clock_now(rawether::Clock::Tai).unwrap();
    let launch = now + Duration::from_millis(200);
    let start = Instant::now();
    timed.send_at(&f, launch.as_nanos() as u64).unwrap();
    assert!(r.recv(Some(Duration::from_secs(2))).unwrap().is_some());
    assert!(
        start.elapsed() >= Duration::from_millis(140),
        "left at its launch time, not at once: {:?}",
        start.elapsed()
    );

    // A launch time already past is refused at once. etf drops it at enqueue,
    // so send_at fails, and the error queue reports invalid parameters (not a missed slot).
    let past = now.checked_sub(Duration::from_secs(1)).unwrap().as_nanos() as u64;
    let e = timed.send_at(&f, past).expect_err("etf refuses a launch time in the past");
    assert_eq!(e.raw_os_error(), Some(libc::ENOBUFS), "{e}");
    let errors = timed.tx_errors().unwrap();
    assert_eq!((errors.invalid, errors.missed), (1, 0), "{errors:?}");
    assert_eq!(timed.tx_errors().unwrap().dropped(), 0, "drained");
}

/// Threat model T-06.
#[test]
fn every_descriptor_is_close_on_exec() {
    use std::os::fd::AsRawFd;
    let Some((_, peer)) = pair() else { return };
    let s = rx(&peer, &[TYPE_A]);
    // SAFETY: F_GETFD reads the descriptor flags of a descriptor we own.
    let flags = unsafe { libc::fcntl(s.as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
}

#[test]
fn the_steady_state_does_not_allocate() {
    let Some((iface, peer)) = pair() else { return };
    let mut r = rx(&peer, &[TYPE_A]);
    let t = tx(&iface);
    let f = frame(r.mac_address(), t.mac_address(), TYPE_A, None, 0);
    // A frame built into one reused buffer for every send.
    let builder = FrameBuilder::new(r.mac_address(), t.mac_address(), TYPE_A);
    let mut built = Vec::with_capacity(1518);
    // Sending with transmit timestamps and reading them allocates nothing.
    let mut st = stamped(&iface);
    for _ in 0..100 {
        t.send(&f).unwrap();
        while r.recv(Some(Duration::from_millis(20))).unwrap().is_some() {}
    }
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    let mut seen = 0;
    for k in 0..1000u32 {
        t.send(&f).unwrap();
        builder.write(&mut built, &k.to_be_bytes());
        t.send(&built).unwrap();
        let id = st.next_tx_id();
        st.send(&f).unwrap();
        assert_eq!(st.tx_timestamp(Some(Duration::from_secs(1))).unwrap().map(|t| t.id), Some(id));
        while let Some(p) = r.recv(Some(Duration::from_millis(100))).unwrap() {
            seen += p.frame().map_or(0, |f| f.payload().len());
            if p.frame().is_some_and(|f| f.payload().starts_with(&k.to_be_bytes())) {
                break;
            }
        }
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    assert!(seen > 0);
    // Other tests run on other threads and allocate; this loop's thread made none, which the
    // counter cannot separate, so the bound is checked only when this test runs alone.
    if std::env::var("RAWETHER_ALLOC_ALONE").is_ok() {
        assert_eq!(after - before, 0, "allocations in the steady state");
    }
}

/// A private veth pair for tests that take links down or delete them; removed on drop.
struct Pair(String, String);

impl Pair {
    fn new(tag: &str) -> Option<Pair> {
        let (a, b) = (format!("rwt{tag}0"), format!("rwt{tag}1"));
        let ip =
            |args: &[&str]| std::process::Command::new("ip").args(args).status().is_ok_and(|s| s.success());
        let _ = ip(&["link", "del", &a]);
        (ip(&["link", "add", &a, "type", "veth", "peer", "name", &b])
            && ip(&["link", "set", &a, "up"])
            && ip(&["link", "set", &b, "up"]))
        .then_some(Pair(a, b))
    }

    fn up(&self) {
        self.set("up");
    }

    /// `ip link set <end>` on the receiving end.
    fn set(&self, state: &str) {
        let s = std::process::Command::new("ip").args(["link", "set", &self.1, state]).status().unwrap();
        assert!(s.success());
    }

    /// Both ends carry frames of up to `mtu` octets of payload.
    fn mtu(&self, mtu: &str) {
        for end in [&self.0, &self.1] {
            let s = std::process::Command::new("ip").args(["link", "set", end, "mtu", mtu]).status().unwrap();
            assert!(s.success());
        }
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip").args(["link", "del", &self.0]).status();
    }
}

/// Threat model T-15: a link going down ends a waiting receive with an error
/// instead of spinning; frames flow again once it is back up.
#[test]
fn a_link_going_down_ends_a_receive_and_frames_return_after_it_comes_up() {
    let Some(_) = pair() else { return };
    let p = Pair::new("d").expect("a private veth pair (the main pair exists, so ip link works)");
    let t = tx(&p.0);
    let mut r = rx(&p.1, &[TYPE_A]);
    let f = frame(MacAddr::BROADCAST, t.mac_address(), TYPE_A, None, 1);
    let flip = {
        let name = p.1.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            std::process::Command::new("ip").args(["link", "set", &name, "down"]).status().unwrap();
        })
    };
    let start = Instant::now();
    let e = r.recv(Some(Duration::from_secs(5))).expect_err("the link went down");
    let took = start.elapsed();
    flip.join().unwrap();
    assert!(took < Duration::from_secs(1), "returned after {took:?}: {e}");
    assert!(e.to_string().contains(&p.1), "names the interface: {e}");
    p.up();
    std::thread::sleep(Duration::from_millis(100));
    t.send(&f).unwrap();
    assert!(r.recv(Some(Duration::from_secs(2))).unwrap().is_some(), "frames flow again");
}

/// Threat model T-15: deleting the interface ends a waiting receive with an error, and later
/// receives wait out their timeout instead of spinning.
#[test]
fn deleting_the_interface_ends_a_receive() {
    let Some(_) = pair() else { return };
    let p = Pair::new("x").expect("a private veth pair (the main pair exists, so ip link works)");
    let mut r = rx(&p.1, &[TYPE_A]);
    let name = p.0.clone();
    let del = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        std::process::Command::new("ip").args(["link", "del", &name]).status().unwrap();
    });
    let start = Instant::now();
    assert!(r.recv(Some(Duration::from_secs(5))).is_err(), "the interface went away");
    assert!(start.elapsed() < Duration::from_secs(1));
    del.join().unwrap();
    let start = Instant::now();
    let later = r.recv(Some(Duration::from_millis(200)));
    assert!(later.is_err() || start.elapsed() >= Duration::from_millis(190), "{later:?}");
}

/// No timeout overflows, and an explicit ring the kernel refuses is an
/// error, not a quiet fallback.
#[test]
fn a_huge_timeout_waits_and_an_impossible_ring_is_refused() {
    let Some((_, peer)) = pair() else { return };
    let mut r = Config::new(&peer).ethertypes([0x88b7u16]).nonblocking(true).open().unwrap();
    assert!(r.recv(Some(Duration::MAX)).unwrap().is_none());
    let odd = rawether::BlockRingConfig { block_size: 1 << 11, ..rawether::BlockRingConfig::default() };
    let e = Config::new(&peer).rx_mode(RxMode::BlockRing(odd)).open().expect_err("not a page multiple");
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
}

/// Threat model T-12: veth has no hardware timestamping, so a request for it reports software.
#[test]
fn hardware_timestamps_on_a_nic_without_them_report_software() {
    let Some((_, peer)) = pair() else { return };
    let r = Config::new(&peer).timestamping(rawether::Timestamping::Hardware).open().unwrap();
    assert_eq!(r.timestamping(), rawether::Timestamping::Software);
}

/// Without a qdisc that honours launch times, the launch time is ignored
/// and the frame leaves at once.
#[test]
fn a_launch_time_without_etf_is_sent_at_once() {
    let Some(_) = pair() else { return };
    let p = Pair::new("t").expect("a private veth pair (the main pair exists, so ip link works)");
    let mut r = rx(&p.1, &[TYPE_A]);
    let timed = Config::new(&p.0)
        .ethertypes([0xffffu16])
        .rx_mode(RxMode::Plain)
        .tx_time(rawether::TxTime::default())
        .open()
        .unwrap();
    let f = frame(MacAddr::BROADCAST, timed.mac_address(), TYPE_A, None, 1);
    let launch = rawether::clock_now(rawether::Clock::Tai).unwrap() + Duration::from_millis(300);
    let start = Instant::now();
    timed.send_at(&f, launch.as_nanos() as u64).unwrap();
    assert!(r.recv(Some(Duration::from_secs(2))).unwrap().is_some());
    assert!(start.elapsed() < Duration::from_millis(100), "held for {:?}", start.elapsed());
}

/// A socket on `iface` that sends with software transmit timestamps and receives nothing.
fn stamped(iface: &str) -> Socket {
    Config::new(iface)
        .ethertypes([0xffffu16])
        .rx_mode(rx_mode())
        .tx_timestamping(rawether::Timestamping::Software)
        .open()
        .unwrap()
}

/// CPU time this thread has used, in clock ticks (`/proc/thread-self/stat`, utime + stime).
fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
    let fields: Vec<&str> = stat.rsplit_once(')').unwrap().1.split_whitespace().collect();
    fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
}

/// Threat model T-16: every frame, sent alone or in a batch, gets the transmit timestamp of the
/// identifier the socket announced for it.
#[test]
fn transmit_timestamps_carry_the_announced_ids() {
    let Some((iface, _)) = pair() else { return };
    let mut s = stamped(&iface);
    assert_eq!(s.tx_timestamping(), rawether::Timestamping::Software);
    let f = frame(MacAddr::BROADCAST, s.mac_address(), TYPE_B, None, 0);
    let before = rawether::clock_now(rawether::Clock::Realtime).unwrap();
    let mut announced = Vec::new();
    let mut got = Vec::new();
    // Read as you go: the kernel keeps only a few hundred unread reports (its receive buffer).
    let collect = |s: &mut Socket, got: &mut Vec<u32>, upto: usize| {
        while got.len() < upto {
            let t = s.tx_timestamp(Some(Duration::from_secs(2))).unwrap().expect("a timestamp per frame");
            assert_eq!(t.timestamp.source, TimestampSource::Software);
            assert!(t.timestamp.as_nanos() >= before.as_nanos() as i128, "not before the sends");
            got.push(t.id);
        }
    };
    for k in 0..1000u32 {
        if k % 100 < 50 {
            announced.push(s.next_tx_id());
            s.send(&f).unwrap();
        } else if k % 100 == 50 {
            let batch = [f.as_slice(); 50];
            let first = s.next_tx_id();
            assert_eq!(s.send_batch(&batch).unwrap(), 50);
            announced.extend((0..50).map(|i| first.wrapping_add(i)));
            assert_eq!(s.next_tx_id(), first.wrapping_add(50));
            collect(&mut s, &mut got, announced.len());
        }
    }
    assert_eq!(announced.len(), 1000);
    collect(&mut s, &mut got, 1000);
    got.sort_unstable();
    announced.sort_unstable();
    assert_eq!(got, announced);
    // Nothing waiting → None after the timeout, at once when non-blocking.
    let start = Instant::now();
    assert!(s.tx_timestamp(Some(Duration::from_millis(50))).unwrap().is_none());
    assert!(start.elapsed() >= Duration::from_millis(45));
    s.set_nonblocking(true).unwrap();
    let start = Instant::now();
    assert!(s.tx_timestamp(None).unwrap().is_none());
    assert!(start.elapsed() < Duration::from_millis(20));
    // Without transmit timestamps the call says how to turn them on.
    let mut plain = tx(&iface);
    assert_eq!(plain.tx_timestamp(None).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
}

/// Threat model T-16: unread timestamps are bounded and counted, and a receive does not spin while
/// timestamps wait.
#[test]
fn unread_transmit_timestamps_are_bounded_and_receiving_does_not_spin() {
    let Some((iface, _)) = pair() else { return };
    let mut s = stamped(&iface);
    let f = frame(MacAddr::BROADCAST, s.mac_address(), TYPE_B, None, 0);
    for _ in 0..15 {
        let batch = [f.as_slice(); 100];
        s.send_batch(&batch).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        // A receive drains the error queue into the socket's own queue as it waits.
        assert!(s.recv(Some(Duration::from_millis(1))).unwrap().is_none());
    }
    let batch = [f.as_slice(); 100];
    s.send_batch(&batch).unwrap(); // left on the kernel's error queue
    std::thread::sleep(Duration::from_millis(5));
    let (start, cpu) = (Instant::now(), cpu_ticks());
    assert!(s.recv(Some(Duration::from_millis(200))).unwrap().is_none());
    assert!(start.elapsed() >= Duration::from_millis(190), "{:?}", start.elapsed());
    assert!(cpu_ticks() - cpu <= 5, "receiving spun: {} ticks", cpu_ticks() - cpu);
    let mut kept = 0;
    while s.tx_timestamp(Some(Duration::ZERO)).unwrap().is_some() {
        kept += 1;
    }
    assert_eq!(kept, 1024);
    assert_eq!(s.tx_errors().unwrap().timestamps_lost, 1600 - 1024);
}

/// Whether the kernel takes each frame's identifier from rawether (`SCM_TS_OPT_ID`, Linux 6.13).
fn kernel_takes_ids() -> bool {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut n = release.split(['.', '-']).map_while(|n| n.trim().parse::<u32>().ok());
    (n.next().unwrap(), n.next().unwrap()) >= (6, 13)
}

/// Threat model T-16: a launch time the qdisc refuses does not shift later identifiers (before
/// Linux 6.13 it does, by one, as documented), and launch-time reports and timestamps are both
/// kept, whichever is read first.
#[test]
fn ids_stay_exact_after_a_refused_send_and_reports_coexist() {
    let Some(_) = pair() else { return };
    let p = Pair::new("s").expect("a private veth pair (the main pair exists, so ip link works)");
    let Some(_etf) = Qdisc::new(&p.0, &etf()) else { return };
    for timestamps_first in [true, false] {
        let mut s = Config::new(&p.0)
            .ethertypes([0xffffu16])
            .rx_mode(RxMode::Plain)
            .tx_time(rawether::TxTime::default())
            .tx_timestamping(rawether::Timestamping::Software)
            .open()
            .unwrap();
        let f = frame(MacAddr::BROADCAST, s.mac_address(), TYPE_A, None, 0);
        let now = rawether::clock_now(rawether::Clock::Tai).unwrap();
        let refused = s.next_tx_id();
        assert!(s.send_at(&f, now.checked_sub(Duration::from_secs(1)).unwrap().as_nanos() as u64).is_err());
        assert_eq!(s.next_tx_id(), refused, "a refused frame uses no identifier");
        // Launch times far enough ahead that a loaded runner does not miss them (a missed one
        // is dropped by etf and has no timestamp).
        let now = rawether::clock_now(rawether::Clock::Tai).unwrap();
        let mut announced = Vec::new();
        for k in 0..10u64 {
            announced.push(s.next_tx_id());
            s.send_at(&f, (now + Duration::from_millis(200 + k)).as_nanos() as u64).unwrap();
        }
        std::thread::sleep(Duration::from_millis(350));
        let read_stamps = |s: &mut Socket| {
            let mut ids: Vec<u32> =
                std::iter::from_fn(|| s.tx_timestamp(Some(Duration::from_secs(1))).unwrap())
                    .take(10)
                    .map(|t| t.id)
                    .collect();
            ids.sort_unstable();
            ids
        };
        let (ids, errors) = if timestamps_first {
            let ids = read_stamps(&mut s);
            (ids, s.tx_errors().unwrap())
        } else {
            let errors = s.tx_errors().unwrap();
            (read_stamps(&mut s), errors)
        };
        let shift = u32::from(!kernel_takes_ids());
        let expected: Vec<u32> = announced.iter().map(|id| id + shift).collect();
        assert_eq!(ids, expected, "timestamps first: {timestamps_first}, {errors:?}");
        assert_eq!((errors.invalid, errors.missed), (1, 0), "timestamps first: {timestamps_first}");
    }
}

/// Veth stamps in software only, and says so.
#[test]
fn veth_reports_software_timestamping_and_no_hardware_clock() {
    let Some((iface, _)) = pair() else { return };
    let info = rawether::timestamp_info(&iface).unwrap();
    assert!(info.software_rx && info.software_tx, "{info:?}");
    assert!(!info.hardware_rx && !info.hardware_tx && info.phc_index.is_none(), "{info:?}");
    assert_eq!(rawether::timestamp_info("no-such-if0").unwrap_err().kind(), std::io::ErrorKind::NotFound);
    let s = Config::new(&iface).tx_timestamping(rawether::Timestamping::Hardware).open().unwrap();
    assert_eq!(s.tx_timestamping(), rawether::Timestamping::Software);
    assert_eq!(s.timestamp_info().unwrap(), info);
}

/// Threat model T-15: a caller that never waits learns of a lost link too, after the frames that
/// came before it, and only once.
#[test]
fn a_polled_socket_reports_a_lost_link_after_the_frames_before_it() {
    let Some(_) = pair() else { return };
    let p = Pair::new("p").expect("a private veth pair (the main pair exists, so ip link works)");
    let t = tx(&p.0);
    let mut r = Config::new(&p.1).ethertypes([TYPE_A]).rx_mode(rx_mode()).nonblocking(true).open().unwrap();
    assert!(r.try_recv().unwrap().is_none());
    for k in 0..3 {
        t.send(&frame(MacAddr::BROADCAST, t.mac_address(), TYPE_A, None, k)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(50)); // longer than a block's timeout
    p.set("down");
    for k in 0..3u32 {
        let f = r.recv(None).unwrap().expect("a frame that came before the link went down");
        assert_eq!(&f.data()[14..18], &k.to_be_bytes());
    }
    let e = r.recv(None).expect_err("the link is down");
    assert_eq!(e.kind(), std::io::ErrorKind::NetworkDown, "{e}");
    assert!(e.to_string().contains(&p.1), "names the interface: {e}");
    assert!(r.try_recv().unwrap().is_none(), "reported once");
    p.up();
    std::thread::sleep(Duration::from_millis(100));
    t.send(&frame(MacAddr::BROADCAST, t.mac_address(), TYPE_A, None, 9)).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    assert!(r.recv(None).unwrap().is_some(), "frames flow again");
}

/// Threat model T-15: unread transmit timestamps wake a poll as an error does, and are none.
#[test]
fn a_polled_socket_keeps_its_transmit_timestamps() {
    let Some((iface, _)) = pair() else { return };
    let mut s = stamped(&iface);
    let id = s.next_tx_id();
    s.send(&frame(MacAddr::BROADCAST, s.mac_address(), TYPE_B, None, 0)).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    for _ in 0..3 {
        assert!(s.try_recv().unwrap().is_none());
    }
    assert_eq!(s.tx_timestamp(Some(Duration::ZERO)).unwrap().map(|t| t.id), Some(id));
}

/// `seq`, then `len` octets that depend on it.
fn jumbo(src: MacAddr, vlan: Option<u16>, seq: u32, len: usize) -> Vec<u8> {
    let mut f = frame(MacAddr::BROADCAST, src, TYPE_A, vlan, seq);
    f.extend((0..len).map(|k| (k as u32 ^ seq) as u8));
    f
}

/// Threat model T-18: frames larger than a ring slot arrive whole, tagged or not, in order among
/// small ones, each with its own content and length.
#[test]
fn jumbo_frames_arrive_whole_and_in_order() {
    let Some(_) = pair() else { return };
    let p = Pair::new("j").expect("a private veth pair (the main pair exists, so ip link works)");
    p.mtu("9000");
    let t = tx(&p.0);
    let mut r = rx(&p.1, &[TYPE_A]);
    let sent: Vec<Vec<u8>> = (0..60)
        .map(|k| {
            jumbo(t.mac_address(), (k % 4 == 1).then_some(0x2007), k, [0, 8000, 1400, 2100][k as usize % 4])
        })
        .collect();
    for f in &sent {
        t.send(f).unwrap();
    }
    for (k, want) in sent.iter().enumerate() {
        let got = r.recv(Some(Duration::from_secs(2))).unwrap().expect("every frame");
        assert_eq!((got.data().len(), got.original_len()), (want.len(), want.len()), "frame {k}");
        assert!(got.data() == want, "frame {k} has its own octets");
        assert!(got.timestamp().is_some());
    }
    assert!(r.try_recv().unwrap().is_none());
}

/// Threat model T-18: when the buffer for copies is full, a frame is cut and says so.
#[test]
fn a_jumbo_frame_without_room_is_marked_truncated() {
    let Some(_) = pair() else { return };
    if expected_path() != RxPath::FrameRing {
        return; // the other paths have no copies
    }
    let p = Pair::new("m").expect("a private veth pair (the main pair exists, so ip link works)");
    p.mtu("9000");
    let t = tx(&p.0);
    let mut r =
        Config::new(&p.1).ethertypes([TYPE_A]).rx_mode(rx_mode()).buffer_size(1 << 15).open().unwrap();
    for k in 0..50 {
        t.send(&jumbo(t.mac_address(), None, k, 8000)).unwrap();
    }
    let (mut whole, mut cut) = (0, 0);
    for k in 0..50u32 {
        let got = r.recv(Some(Duration::from_secs(2))).unwrap().expect("every frame, whole or not");
        assert_eq!(got.original_len(), 8060);
        assert_eq!(&got.data()[14..18], &k.to_be_bytes(), "in order");
        if got.is_truncated() {
            assert!(got.data().len() > 1900);
            cut += 1;
        } else {
            whole += 1;
        }
    }
    assert!(whole > 0 && cut > 0, "whole {whole}, cut {cut}");
}

/// A small `buffer_size` limits how much waits, not how large one frame is.
#[test]
fn a_small_buffer_does_not_cut_a_frame() {
    let Some(_) = pair() else { return };
    let p = Pair::new("b").expect("a private veth pair (the main pair exists, so ip link works)");
    p.mtu("9000");
    let t = tx(&p.0);
    let mut r = Config::new(&p.1).ethertypes([TYPE_A]).rx_mode(rx_mode()).buffer_size(4096).open().unwrap();
    let f = jumbo(t.mac_address(), None, 1, 8000);
    t.send(&f).unwrap();
    let got = r.recv(Some(Duration::from_secs(2))).unwrap().expect("the frame");
    assert!(got.data() == f);
}

/// A refused send returns the system's own error, which a caller can branch on.
#[test]
fn a_refused_send_returns_the_systems_error() {
    let Some(_) = pair() else { return };
    let p = Pair::new("e").expect("a private veth pair (the main pair exists, so ip link works)");
    let t = tx(&p.1);
    let f = frame(MacAddr::BROADCAST, t.mac_address(), TYPE_A, None, 1);
    assert_eq!(t.send(&[0; 4000]).unwrap_err().raw_os_error(), Some(libc::EMSGSIZE));
    assert_eq!(t.send_batch(&[&f, &[0; 4000], &f]).unwrap(), 1, "stops at the frame that is refused");
    assert_eq!(t.send_batch(&[&[0; 4000], &f]).unwrap_err().raw_os_error(), Some(libc::EMSGSIZE));
    assert_eq!(t.send_batch(&[]).unwrap(), 0);
    p.set("down");
    for sent in [t.send(&f), t.send_batch(&[&f]).map(|_| ())] {
        assert_eq!(sent.unwrap_err().raw_os_error(), Some(libc::ENETDOWN));
    }
}

/// Threat model T-09: a batch with launch times needs the same configuration as one frame, and its
/// frames carry their own identifiers.
#[test]
fn a_timed_batch_needs_configuration_and_numbers_its_frames() {
    let Some((iface, _)) = pair() else { return };
    let t = tx(&iface);
    let f = frame(MacAddr::BROADCAST, t.mac_address(), TYPE_A, None, 1);
    assert_eq!(t.send_batch_at(&[(f.as_slice(), 1)]).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    let mut s = Config::new(&iface)
        .ethertypes([0xffffu16])
        .tx_time(rawether::TxTime::default())
        .tx_timestamping(rawether::Timestamping::Software)
        .open()
        .unwrap();
    let now = rawether::clock_now(rawether::Clock::Tai).unwrap().as_nanos() as u64;
    let first = s.next_tx_id();
    assert_eq!(s.send_batch_at(&[(f.as_slice(), now); 100]).unwrap(), 100);
    assert_eq!(s.next_tx_id(), first.wrapping_add(100));
    let mut ids: Vec<u32> = std::iter::from_fn(|| s.tx_timestamp(Some(Duration::from_millis(200))).unwrap())
        .map(|t| t.id)
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, (0..100).map(|k| first.wrapping_add(k)).collect::<Vec<_>>());
}

/// Threat model T-09: each frame of a batch leaves at its own launch time, also in a batch longer
/// than one system call takes, on `etf` and on `fq`, which are on different clocks.
#[test]
fn a_timed_batch_leaves_frame_by_frame() {
    use rawether::Clock;
    let Some(_) = pair() else { return };
    let p = Pair::new("q").expect("a private veth pair (the main pair exists, so ip link works)");
    for (qdisc, clock, early) in [(etf(), Clock::Tai, ETF_EARLY), ("fq".to_owned(), Clock::Monotonic, 0)] {
        let Some(_qdisc) = Qdisc::new(&p.0, &qdisc) else { continue };
        let mut r = rx(&p.1, &[TYPE_A]);
        let tx_time = rawether::TxTime { clock, ..rawether::TxTime::default() };
        let t = Config::new(&p.0).ethertypes([0xffffu16]).tx_time(tx_time).open().unwrap();
        let now = || rawether::clock_now(clock).unwrap().as_nanos() as u64;
        let start = now() + 200_000_000;
        let at = |k: u32| start + 1_000_000 * u64::from(k);
        let frames: Vec<Vec<u8>> =
            (0..100).map(|k| frame(MacAddr::BROADCAST, t.mac_address(), TYPE_A, None, k)).collect();
        let batch: Vec<(&[u8], u64)> = frames.iter().zip(0..).map(|(f, k)| (f.as_slice(), at(k))).collect();
        assert_eq!(t.send_batch_at(&batch).unwrap(), 100, "{qdisc}, {clock:?}");
        for k in 0..100u32 {
            let p = r.recv(Some(Duration::from_secs(2))).unwrap().expect("each frame of the batch");
            assert_eq!(&p.data()[14..18], &k.to_be_bytes(), "in order: {qdisc}, {clock:?}");
            assert!(now() + early >= at(k), "{qdisc}, {clock:?}: frame {k} left before its time");
        }
    }
}

/// Everything waiting on `s`, by sequence number; only frames of `TYPE_A` may get through.
fn drain(s: &mut Socket, wait: Duration) -> Vec<u32> {
    let mut got = Vec::new();
    while let Some(p) = s.recv(Some(wait)).unwrap() {
        let f = p.frame().unwrap();
        assert_eq!(f.ethertype(), TYPE_A, "filtered");
        got.push(u32::from_be_bytes(f.payload()[..4].try_into().unwrap()));
    }
    got
}

/// Threat model T-17: each frame reaches exactly one socket of a group, and a frame a member sends
/// reaches none.
#[test]
fn a_group_delivers_each_frame_once() {
    use rawether::{Fanout, FanoutMode};
    let Some((iface, peer)) = pair() else { return };
    let config = Config::new(&peer)
        .ethertypes([TYPE_A])
        .rx_mode(rx_mode())
        .fanout(Fanout::new(0x7277, FanoutMode::LoadBalance));
    let mut group: Vec<Socket> = (0..3).map(|_| config.open().unwrap()).collect();
    let t = tx(&iface);
    for k in 0..300 {
        t.send(&frame(MacAddr::BROADCAST, t.mac_address(), TYPE_A, None, k)).unwrap();
        t.send(&frame(MacAddr::BROADCAST, t.mac_address(), TYPE_B, None, k)).unwrap();
    }
    let wait = Duration::from_millis(50);
    let shares: Vec<Vec<u32>> = group.iter_mut().map(|s| drain(s, wait)).collect();
    assert!(shares.iter().all(|s| !s.is_empty()), "{:?}", shares.iter().map(Vec::len).collect::<Vec<_>>());
    let mut all: Vec<u32> = shares.concat();
    all.sort_unstable();
    assert_eq!(all, (0..300).collect::<Vec<_>>());

    group[0].send(&frame(MacAddr::BROADCAST, group[0].mac_address(), TYPE_A, None, 1)).unwrap();
    assert!(group.iter_mut().all(|s| drain(s, wait).is_empty()));

    // Another mode under the same number is refused, naming the group.
    let other = config.clone().fanout(Fanout::new(0x7277, FanoutMode::Cpu)).open();
    let e = other.expect_err("the group has another mode").to_string();
    assert!(e.contains(&0x7277.to_string()), "{e}");
}

/// Threat model T-17: a socket that joins a group under a flood gets no frame another member
/// gets too.
#[test]
fn joining_a_group_under_load_duplicates_nothing() {
    use rawether::{Fanout, FanoutMode};
    use std::sync::atomic::AtomicBool;
    let Some((iface, peer)) = pair() else { return };
    let config = Config::new(&peer)
        .ethertypes([TYPE_A])
        .rx_mode(rx_mode())
        .fanout(Fanout::new(0x7278, FanoutMode::LoadBalance));
    let mut first = config.open().unwrap();
    for round in 0..20 {
        let stop = AtomicBool::new(false);
        let (mut second, seen) = std::thread::scope(|scope| {
            scope.spawn(|| {
                let t = tx(&iface);
                let frames: Vec<Vec<u8>> = (0..1 << 15)
                    .map(|k| frame(MacAddr::BROADCAST, t.mac_address(), TYPE_A, None, k))
                    .collect();
                for batch in frames.chunks(8) {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let refs: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
                    t.send_batch(&refs).unwrap();
                }
            });
            // Read all along, so that what arrives in the instant of joining is not dropped.
            let reader = scope.spawn(|| {
                let mut seen = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    if let Some(p) = first.recv(Some(Duration::from_millis(1))).unwrap() {
                        seen.push(u32::from_be_bytes(p.data()[14..18].try_into().unwrap()));
                    }
                }
                seen.extend(drain(&mut first, Duration::from_millis(5)));
                seen
            });
            std::thread::sleep(Duration::from_millis(12));
            let second = config.open().unwrap();
            std::thread::sleep(Duration::from_millis(1));
            stop.store(true, Ordering::Relaxed);
            (second, reader.join().unwrap())
        });
        let seen: std::collections::HashSet<u32> = seen.into_iter().collect();
        let twice: Vec<u32> =
            drain(&mut second, Duration::from_millis(5)).into_iter().filter(|k| seen.contains(k)).collect();
        assert!(twice.is_empty(), "round {round}: delivered twice: {twice:?}");
    }
}
