//! Linux: AF_PACKET with a frame ring (TPACKET_V2), a block ring (TPACKET_V3) or one system call
//! per frame.
//!
//! Every `unsafe` block below wraps one system call or one access to the memory the kernel
//! shares through the ring, and says why it is sound.

mod caps;
mod nic;
mod queue;
mod ring;
mod tx;

use std::cell::Cell;
use std::collections::VecDeque;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

pub(crate) use caps::drop_capabilities;
pub(crate) use nic::timestamp_info;
use queue::Queue;
use ring::{BlockRing, FrameRing};
use tx::{IdMode, TX_QUEUE};

use super::deadline;
use super::unix::{Ready, ifr_name, interface_index, last_error, set_nonblocking, socket_error, wait};
use crate::bpf::{Insn, Program, op};
use crate::config::{Clock, Config, Fanout, FanoutMode, FrameRingConfig, RxMode, Timestamping, TxTime};
use crate::packet::{MacAddr, Packet, RxPath, Stats, Timestamp, TxErrors, TxTimestamp};

/// Head-room in front of every frame, for putting a stripped VLAN tag back.
const RESERVE: usize = 4;

fn setopt<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, value: &T, what: &str) -> io::Result<()> {
    // SAFETY: `value` points to a live `T` and the length passed is exactly its size.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            std::ptr::from_ref(value).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    if r < 0 { Err(last_error(what)) } else { Ok(()) }
}

/// What to do with each frame received.
#[derive(Clone, Copy, Debug)]
struct Delivery {
    /// Put a stripped VLAN tag back.
    restore_vlan: bool,
    /// Deliver the frames this host sends.
    own_frames: bool,
    timestamps: bool,
}

/// Where the next frame is, so that the borrow of the ring or buffer is taken once, at the end.
struct Found {
    /// In the queue's buffer rather than in the ring.
    queued: bool,
    start: usize,
    len: usize,
    original_len: usize,
    timestamp: Option<Timestamp>,
    vlan_restored: bool,
}

/// Where received frames come from.
#[derive(Debug)]
enum Receiver {
    Frame(FrameRing),
    Block(BlockRing),
    Plain,
}

/// An open AF_PACKET socket.
#[derive(Debug)]
pub(crate) struct Inner {
    // Drop order: the ring is unmapped before the socket closes.
    rx: Receiver,
    queue: Queue,
    fd: OwnedFd,
    name: String,
    index: u32,
    mac: MacAddr,
    /// The timestamping this socket delivers (a hardware request may have become software).
    timestamping: Timestamping,
    delivery: Delivery,
    tx_time: Option<TxTime>,
    nonblocking: bool,
    stats: Stats,
    /// Launch-time drops read from the error queue and not yet returned by `tx_errors`.
    tx_pending: TxErrors,
    /// The transmit timestamping this socket delivers.
    tx_timestamping: Timestamping,
    /// The id of the next frame sent, and how ids reach the kernel.
    next_id: Cell<u32>,
    id_mode: Cell<IdMode>,
    /// Transmit timestamps read from the error queue and not yet handed out.
    tx_stamps: VecDeque<TxTimestamp>,
}

impl Inner {
    pub(crate) fn open(cfg: &Config, program: Option<&Program>) -> io::Result<Inner> {
        // SAFETY: plain system call; protocol 0 means the socket receives nothing until it is
        // bound, so no frame can be queued before the filter is in place.
        let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::PermissionDenied {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "opening an AF_PACKET socket needs CAP_NET_RAW (grant it to the binary with `setcap cap_net_raw+ep`, or run in a container that has it)",
                ));
            }
            return Err(io::Error::new(e.kind(), format!("socket(AF_PACKET): {e}")));
        }
        // SAFETY: `raw` is a descriptor we just created and own.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let index = interface_index(&cfg.interface)?;
        let mac = nic::hardware_address(&fd, &cfg.interface)?;

        // Members of a group share one hook, which a socket joins after it is bound: until then
        // it would receive what the others receive, so it refuses every frame.
        if let Some(p) = program.filter(|_| cfg.fanout.is_none()) {
            attach_filter(&fd, p.instructions())?;
        } else if cfg.fanout.is_some() {
            attach_filter(&fd, &[Insn::new(op::RET | op::K, 0, 0, 0)])?;
        }
        // Kernels from 4.20 drop our own transmissions before they reach the socket; older ones
        // are filtered by packet type on receive below.
        if !cfg.see_outgoing {
            let _ = setopt(
                &fd,
                libc::SOL_PACKET,
                libc::PACKET_IGNORE_OUTGOING,
                &1 as &libc::c_int,
                "PACKET_IGNORE_OUTGOING",
            );
        }
        let (want_rx, want_tx) =
            (cfg.timestamping == Timestamping::Hardware, cfg.tx_timestamping == Timestamping::Hardware);
        let (hw_rx, hw_tx) = if want_rx || want_tx {
            nic::hardware_timestamps(&fd, &cfg.interface, want_rx, want_tx)
        } else {
            (false, false)
        };
        let downgrade = |t: Timestamping, hw: bool| {
            if t == Timestamping::Hardware && !hw { Timestamping::Software } else { t }
        };
        let timestamping = downgrade(cfg.timestamping, hw_rx);
        let tx_timestamping = downgrade(cfg.tx_timestamping, hw_tx);
        let hardware = timestamping == Timestamping::Hardware;

        // `Auto` falls back to the plain path (and `rx_path` says so); an explicit ring that the
        // kernel refuses is an error, not a quiet downgrade.
        let rx = match cfg.rx {
            RxMode::Plain => Receiver::Plain,
            RxMode::Auto => FrameRing::open(&fd, FrameRingConfig::default(), hardware)
                .map_or(Receiver::Plain, Receiver::Frame),
            RxMode::FrameRing(f) => Receiver::Frame(FrameRing::open(&fd, f, hardware)?),
            RxMode::BlockRing(b) => Receiver::Block(BlockRing::open(&fd, b, hardware)?),
        };
        receive_buffer(&fd, cfg.buffer_size)?;

        // SAFETY: an all-zero `sockaddr_ll` is a valid value of a C struct of integers.
        let mut sll: libc::sockaddr_ll = unsafe { zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = index as libc::c_int;
        // SAFETY: `sll` is a live `sockaddr_ll` and the length passed is its size.
        let r = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const sll).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(last_error(&format!("bind to {}", cfg.interface)));
        }

        if let Some(f) = cfg.fanout {
            join_fanout(&fd, f, cfg.see_outgoing)?;
            match program {
                Some(p) => attach_filter(&fd, p.instructions())?,
                None => setopt(&fd, libc::SOL_SOCKET, libc::SO_DETACH_FILTER, &0, "SO_DETACH_FILTER")?,
            }
        }

        for group in &cfg.multicast {
            membership(&fd, index, libc::PACKET_MR_MULTICAST, Some(*group))?;
        }
        if cfg.all_multicast {
            membership(&fd, index, libc::PACKET_MR_ALLMULTI, None)?;
        }
        if cfg.promiscuous {
            membership(&fd, index, libc::PACKET_MR_PROMISC, None)?;
        }

        // The plain path's metadata: the stripped VLAN tag and the timestamps.
        setopt(&fd, libc::SOL_PACKET, libc::PACKET_AUXDATA, &1 as &libc::c_int, "PACKET_AUXDATA")?;
        let mut flags = 0;
        if timestamping != Timestamping::Off {
            flags |= libc::SOF_TIMESTAMPING_RX_SOFTWARE | libc::SOF_TIMESTAMPING_SOFTWARE;
            if hardware {
                flags |= libc::SOF_TIMESTAMPING_RX_HARDWARE | libc::SOF_TIMESTAMPING_RAW_HARDWARE;
            }
        }
        if tx_timestamping != Timestamping::Off {
            // One report per frame, numbered, without the frame looped back.
            flags |= libc::SOF_TIMESTAMPING_TX_SOFTWARE
                | libc::SOF_TIMESTAMPING_SOFTWARE
                | libc::SOF_TIMESTAMPING_OPT_ID
                | libc::SOF_TIMESTAMPING_OPT_TSONLY;
            if tx_timestamping == Timestamping::Hardware {
                flags |= libc::SOF_TIMESTAMPING_TX_HARDWARE | libc::SOF_TIMESTAMPING_RAW_HARDWARE;
            }
        }
        if flags != 0 {
            setopt(&fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPING, &(flags as libc::c_int), "SO_TIMESTAMPING")?;
        }
        if let Some(p) = cfg.priority {
            setopt(&fd, libc::SOL_SOCKET, libc::SO_PRIORITY, &(p as libc::c_int), "SO_PRIORITY")?;
        }
        if cfg.qdisc_bypass {
            setopt(
                &fd,
                libc::SOL_PACKET,
                libc::PACKET_QDISC_BYPASS,
                &1 as &libc::c_int,
                "PACKET_QDISC_BYPASS",
            )?;
        }
        if let Some(t) = cfg.tx_time {
            let mut flags = 0;
            if t.deadline {
                flags |= libc::SOF_TXTIME_DEADLINE_MODE;
            }
            if t.report_errors {
                flags |= libc::SOF_TXTIME_REPORT_ERRORS;
            }
            let v = libc::sock_txtime { clockid: clock_id(t.clock), flags };
            setopt(&fd, libc::SOL_SOCKET, libc::SO_TXTIME, &v, "SO_TXTIME (needs Linux 4.19)")?;
        }
        if cfg.nonblocking {
            set_nonblocking(fd.as_fd(), true)?;
        }
        Ok(Inner {
            queue: Queue::new(!matches!(rx, Receiver::Block(_))),
            rx,
            fd,
            name: cfg.interface.clone(),
            index,
            mac,
            timestamping,
            delivery: Delivery {
                restore_vlan: cfg.restore_vlan,
                own_frames: cfg.see_outgoing,
                timestamps: timestamping != Timestamping::Off,
            },
            tx_time: cfg.tx_time,
            nonblocking: cfg.nonblocking,
            stats: Stats::default(),
            tx_pending: TxErrors::default(),
            tx_timestamping,
            next_id: Cell::new(0),
            id_mode: Cell::new(IdMode::Explicit),
            tx_stamps: VecDeque::with_capacity(if tx_timestamping == Timestamping::Off {
                0
            } else {
                TX_QUEUE
            }),
        })
    }

    pub(crate) fn interface(&self) -> &str {
        &self.name
    }

    pub(crate) fn index(&self) -> u32 {
        self.index
    }

    pub(crate) fn mac(&self) -> MacAddr {
        self.mac
    }

    pub(crate) fn rx_path(&self) -> RxPath {
        match self.rx {
            Receiver::Frame(_) => RxPath::FrameRing,
            Receiver::Block(_) => RxPath::BlockRing,
            Receiver::Plain => RxPath::Plain,
        }
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub(crate) fn timestamping(&self) -> Timestamping {
        self.timestamping
    }

    pub(crate) fn tx_timestamping(&self) -> Timestamping {
        self.tx_timestamping
    }

    /// The next frame, whatever the path: take one that is waiting, else report an error that
    /// followed the last one, else wait.
    pub(crate) fn recv(&mut self, timeout: Option<Duration>) -> io::Result<Option<Packet<'_>>> {
        let timeout = if self.nonblocking { Some(Duration::ZERO) } else { timeout };
        let deadline = deadline(timeout);
        // Reading the socket reports its error. Looking at a ring does not, so a ring is polled at
        // least once before "nothing is waiting": a caller that never waits learns of a lost link.
        let mut polled = matches!(self.rx, Receiver::Plain);
        let found = loop {
            let fd = self.fd.as_fd();
            let next = match &mut self.rx {
                Receiver::Frame(r) => r.next(self.delivery, fd, &mut self.queue),
                Receiver::Block(r) => r.next(self.delivery),
                Receiver::Plain => self.queue.next(self.delivery, fd),
            };
            if let Some(found) = next {
                break found;
            }
            if let Some(e) = self.queue.error.take() {
                return Err(self.link_error(&e));
            }
            let remaining = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if polled && remaining == Some(Duration::ZERO) {
                return Ok(None);
            }
            polled = true;
            match wait(self.fd.as_fd(), remaining, libc::POLLIN)? {
                Ready::Readable => {}
                Ready::Timeout => return Ok(None),
                Ready::Error => self.on_socket_error()?,
            }
        };
        let data = match &self.rx {
            // SAFETY: a ring's `next` returned this range, in a slot or block that is released by
            // the next call of `next` at the earliest, which the packet's borrow of `self` rules
            // out while it lives.
            Receiver::Frame(r) if !found.queued => unsafe { r.map.slice(found.start, found.len) },
            // SAFETY: as above.
            Receiver::Block(r) => unsafe { r.map.slice(found.start, found.len) },
            _ => &self.queue.buf[found.start..found.start + found.len],
        };
        Ok(Some(Packet {
            data,
            original_len: found.original_len,
            timestamp: found.timestamp,
            vlan_restored: found.vlan_restored,
        }))
    }

    /// The descriptor reported an error or a hang-up. Keep the socket's pending error (link down,
    /// interface removed) for after the frames that came before it; or, when only reports
    /// about sent frames were queued, take those.
    fn on_socket_error(&mut self) -> io::Result<()> {
        if let Some(e) = socket_error(self.fd.as_fd()) {
            self.queue.error = Some(e);
        } else if self.drain_error_queue()? == 0 {
            self.queue.error = Some(io::Error::new(io::ErrorKind::BrokenPipe, "the socket hung up"));
        }
        Ok(())
    }

    fn link_error(&self, e: &io::Error) -> io::Error {
        io::Error::new(e.kind(), format!("interface {}: {e}", self.name))
    }

    pub(crate) fn stats(&mut self) -> io::Result<Stats> {
        // SAFETY: all-zero is a valid `tpacket_stats_v3`.
        let mut st: libc::tpacket_stats_v3 = unsafe { zeroed() };
        let mut len = size_of::<libc::tpacket_stats_v3>() as libc::socklen_t;
        // SAFETY: `st` and `len` are live and `len` states the buffer's size; the kernel writes
        // at most that many octets (8 for TPACKET_V1/V2 sockets, 12 for V3).
        let r = unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                (&raw mut st).cast(),
                &raw mut len,
            )
        };
        if r < 0 {
            return Err(last_error("PACKET_STATISTICS"));
        }
        // The kernel resets its counters on every read, and its `tp_packets` includes the drops.
        let drops = u64::from(st.tp_drops);
        self.stats.dropped += drops;
        self.stats.received += u64::from(st.tp_packets).saturating_sub(drops);
        Ok(self.stats)
    }

    pub(crate) fn set_nonblocking(&mut self, on: bool) -> io::Result<()> {
        set_nonblocking(self.fd.as_fd(), on)?;
        self.nonblocking = on;
        Ok(())
    }
}

/// Ask for a receive buffer of `octets`: past the system's limit where the process may
/// (`CAP_NET_ADMIN`), else up to it. It holds frames on the plain path, frames larger than a slot
/// on the frame ring, and unread transmit reports on every path.
fn receive_buffer(fd: &OwnedFd, octets: usize) -> io::Result<()> {
    // The kernel doubles the value for its own overhead.
    let n = libc::c_int::try_from(octets).unwrap_or(libc::c_int::MAX / 2);
    setopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &n, "SO_RCVBUFFORCE")
        .or_else(|_| setopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &n, "SO_RCVBUF"))
}

/// Join a fanout group. The socket is bound, with a filter that refuses everything.
fn join_fanout(fd: &OwnedFd, f: Fanout, own_frames: bool) -> io::Result<()> {
    let mut kind = match f.mode {
        FanoutMode::Hash => libc::PACKET_FANOUT_HASH,
        FanoutMode::LoadBalance => libc::PACKET_FANOUT_LB,
        FanoutMode::Cpu => libc::PACKET_FANOUT_CPU,
        FanoutMode::Queue => libc::PACKET_FANOUT_QM,
    };
    if f.rollover {
        kind |= libc::PACKET_FANOUT_FLAG_ROLLOVER;
    }
    let join = |kind: libc::c_uint| {
        let arg = (u32::from(f.group) | kind << 16) as libc::c_int;
        setopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_FANOUT,
            &arg,
            &format!(
                "PACKET_FANOUT group {} (every member needs the same mode, options and interface)",
                f.group
            ),
        )
    };
    if own_frames {
        return join(kind);
    }
    // The group's hook ignores the per-socket setting and has a flag of its own; kernels that do
    // not know it deliver own frames, which are skipped on receive.
    join(kind | libc::PACKET_FANOUT_FLAG_IGNORE_OUTGOING).or_else(|_| join(kind))
}

fn attach_filter(fd: &OwnedFd, program: &[Insn]) -> io::Result<()> {
    let mut insns: Vec<libc::sock_filter> =
        program.iter().map(|i| libc::sock_filter { code: i.code, jt: i.jt, jf: i.jf, k: i.k }).collect();
    let prog = libc::sock_fprog { len: insns.len() as libc::c_ushort, filter: insns.as_mut_ptr() };
    // `insns` outlives the call; the kernel copies the program.
    setopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog, "SO_ATTACH_FILTER")
}

fn membership(fd: &OwnedFd, index: u32, kind: libc::c_int, mac: Option<MacAddr>) -> io::Result<()> {
    // SAFETY: all-zero is a valid `packet_mreq`.
    let mut m: libc::packet_mreq = unsafe { zeroed() };
    m.mr_ifindex = index as libc::c_int;
    m.mr_type = kind as libc::c_ushort;
    if let Some(mac) = mac {
        m.mr_alen = 6;
        m.mr_address[..6].copy_from_slice(&mac.0);
    }
    setopt(fd, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &m, "PACKET_ADD_MEMBERSHIP")
}

fn clock_id(clock: Clock) -> libc::clockid_t {
    match clock {
        Clock::Tai => libc::CLOCK_TAI,
        Clock::Monotonic => libc::CLOCK_MONOTONIC,
        Clock::Realtime => libc::CLOCK_REALTIME,
    }
}

pub(crate) fn clock_now(clock: Clock) -> io::Result<Duration> {
    // SAFETY: all-zero is a valid `timespec`.
    let mut ts: libc::timespec = unsafe { zeroed() };
    // SAFETY: `ts` is live and writable.
    if unsafe { libc::clock_gettime(clock_id(clock), &raw mut ts) } < 0 {
        return Err(last_error("clock_gettime"));
    }
    Ok(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}
