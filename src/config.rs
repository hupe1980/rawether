//! How a socket is opened.

use std::io;

use crate::EtherType;
use crate::Socket;
use crate::bpf::Program;
use crate::packet::MacAddr;

/// Which frames reach the socket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Filter {
    /// Every frame on the interface.
    #[default]
    All,
    /// Frames whose EtherType is in the set — untagged, or behind one or two 802.1Q/802.1ad
    /// tags. Compiled with [`Program::ethertypes`].
    EtherTypes(Vec<EtherType>),
    /// A classic-BPF program of the caller's.
    Bpf(Program),
}

/// How received frames reach user space.
///
/// | Mode | A lone frame arrives | Frames per second | Frames larger than its slot or block |
/// |---|---|---|---|
/// | [`FrameRing`](RxMode::FrameRing) | at once | high | whole, through a copy |
/// | [`BlockRing`](RxMode::BlockRing) | after the block timeout, 1 ms at least | highest | cut and marked |
/// | [`Plain`](RxMode::Plain) | at once | one system call per frame | whole |
///
/// macOS and FreeBSD have one path, the BPF device, whatever the mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RxMode {
    /// The frame ring with the default geometry, or [`Plain`](RxMode::Plain) where the kernel
    /// refuses the ring. [`Socket::rx_path`] says which.
    #[default]
    Auto,
    /// A TPACKET_V2 ring: one slot per frame, in memory shared with the kernel, handed over as the
    /// frame arrives. Opening fails if the kernel refuses it.
    FrameRing(FrameRingConfig),
    /// A TPACKET_V3 ring: the kernel packs frames into blocks and hands over a block when it is
    /// full or its timeout expires. Opening fails if the kernel refuses it.
    BlockRing(BlockRingConfig),
    /// One `recvmsg` per frame, and no shared memory.
    Plain,
}

impl RxMode {
    /// The block ring with the default geometry, for recording or counting at high frame rates
    /// where a millisecond of delay does not matter.
    pub fn throughput() -> RxMode {
        RxMode::BlockRing(BlockRingConfig::default())
    }
}

/// The geometry of a frame ring (TPACKET_V2): one slot per frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameRingConfig {
    /// Octets per slot, headers included (a multiple of 16, 128 to 65 536). A frame larger than
    /// a slot, less about 80 octets of headers, is still delivered whole: the kernel queues a copy
    /// beside the ring, in the receive buffer ([`Config::buffer_size`]), at the cost of one
    /// system call. Only when that buffer is full is it cut to the slot and marked truncated.
    /// On a link with jumbo frames, slots that hold them avoid the copy.
    pub frame_size: u32,
    /// Slots in the ring: how many frames can wait while the reader is busy.
    pub frame_count: u32,
}

impl Default for FrameRingConfig {
    /// 4 096 slots of 2 048 octets (8 MiB): room for 1 500-octet frames and their headers.
    fn default() -> FrameRingConfig {
        FrameRingConfig { frame_size: 2048, frame_count: 4096 }
    }
}

/// The geometry of a block ring (TPACKET_V3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRingConfig {
    /// Octets per block: a power of two, a multiple of the page size. A frame that exceeds a
    /// block is cut and marked truncated.
    pub block_size: u32,
    /// Blocks in the ring.
    pub block_count: u32,
    /// The frame size the kernel is told about, in octets. Frames are packed into a block by
    /// their own length, so this does not cap a frame.
    pub frame_size: u32,
    /// How long the kernel waits before handing over a block that is not full, in milliseconds;
    /// 0 lets the kernel choose by link speed. This bounds the delay when traffic is light.
    pub retire_ms: u32,
}

impl Default for BlockRingConfig {
    /// 64 blocks of 64 KiB (4 MiB), 1 ms block timeout.
    ///
    /// Many small blocks rather than a few large ones: at a low frame rate the kernel hands over a
    /// block with whatever it holds, often one frame, so the number of blocks is how many frames
    /// the ring keeps while the reader is busy.
    fn default() -> BlockRingConfig {
        BlockRingConfig { block_size: 1 << 16, block_count: 64, frame_size: 2048, retire_ms: 1 }
    }
}

/// How a fanout group spreads frames over its sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FanoutMode {
    /// By flow, so that the frames of one flow stay in order on one socket. Flows are told apart
    /// by IP addresses and ports: frames of other protocols may all reach the same socket.
    Hash,
    /// Each socket in turn.
    LoadBalance,
    /// By the CPU the frame arrived on.
    Cpu,
    /// By the NIC queue the frame arrived on.
    Queue,
}

/// Membership in a group of sockets that share one interface's frames (Linux): each frame reaches
/// one of them. See [`Config::fanout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fanout {
    /// The group, a number shared by its sockets within the network namespace.
    pub group: u16,
    /// How frames are spread.
    pub mode: FanoutMode,
    /// Pass a frame on to another socket of the group when the chosen one is full.
    pub rollover: bool,
}

impl Fanout {
    /// Membership in `group`, without rollover.
    pub const fn new(group: u16, mode: FanoutMode) -> Fanout {
        Fanout { group, mode, rollover: false }
    }
}

/// Receive timestamps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Timestamping {
    /// None.
    Off,
    /// The kernel's, on `CLOCK_REALTIME`.
    #[default]
    Software,
    /// The NIC's where it stamps received frames, otherwise the kernel's; each frame says which
    /// it got, and [`Socket::timestamping`] what the socket delivers. On Linux the NIC's
    /// device-wide configuration is read first and never lowered: a NIC that already stamps
    /// (for example for `ptp4l`) is used as it is. One that stamps nothing is switched on, which
    /// needs `CAP_NET_ADMIN`: for every frame, or for PTP event frames if it can do only those.
    Hardware,
}

/// A clock a launch time is expressed on. The queueing discipline decides which it accepts:
/// `etf` and `taprio` take [`Tai`](Clock::Tai) only. `fq` takes [`Monotonic`](Clock::Monotonic); it
/// drops frames timed on the other clocks as far too early before Linux 7.2, which accepts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Clock {
    /// International Atomic Time (`CLOCK_TAI`), the time PTP distributes.
    Tai,
    /// `CLOCK_MONOTONIC`.
    Monotonic,
    /// `CLOCK_REALTIME`.
    Realtime,
}

/// Launch-time transmission (`SO_TXTIME`, Linux).
///
/// A frame sent with [`Socket::send_at`] leaves at the given time on `clock`. The egress queue
/// needs a queueing discipline that honours it: `etf` (also in the NIC's hardware, or below
/// `taprio` in txtime-assisted mode), or `fq`; each has its own [`Clock`]. Without one the launch time is ignored and the
/// frame leaves at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TxTime {
    /// The clock launch times are on. With `etf`, the one it was configured with.
    pub clock: Clock,
    /// `SOF_TXTIME_DEADLINE_MODE`: the time is a deadline rather than an exact launch time.
    pub deadline: bool,
    /// `SOF_TXTIME_REPORT_ERRORS`: frames the qdisc drops are reported, by reason, through
    /// [`Socket::tx_errors`].
    pub report_errors: bool,
}

impl Default for TxTime {
    fn default() -> TxTime {
        TxTime { clock: Clock::Tai, deadline: false, report_errors: true }
    }
}

/// Everything [`Socket::open`] needs.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent switches of a builder, not a state machine
pub struct Config {
    pub(crate) interface: String,
    pub(crate) filter: Filter,
    pub(crate) multicast: Vec<MacAddr>,
    pub(crate) all_multicast: bool,
    pub(crate) promiscuous: bool,
    pub(crate) rx: RxMode,
    pub(crate) fanout: Option<Fanout>,
    pub(crate) timestamping: Timestamping,
    pub(crate) tx_timestamping: Timestamping,
    pub(crate) priority: Option<u32>,
    pub(crate) tx_time: Option<TxTime>,
    pub(crate) qdisc_bypass: bool,
    pub(crate) nonblocking: bool,
    pub(crate) restore_vlan: bool,
    pub(crate) see_outgoing: bool,
    pub(crate) buffer_size: usize,
}

impl Config {
    /// A socket on `interface` that receives every frame.
    pub fn new(interface: impl Into<String>) -> Config {
        Config {
            interface: interface.into(),
            filter: Filter::All,
            multicast: Vec::new(),
            all_multicast: false,
            promiscuous: false,
            rx: RxMode::Auto,
            fanout: None,
            timestamping: Timestamping::Software,
            tx_timestamping: Timestamping::Off,
            priority: None,
            tx_time: None,
            qdisc_bypass: false,
            nonblocking: false,
            restore_vlan: true,
            see_outgoing: false,
            buffer_size: 1 << 20,
        }
    }

    /// Receive only frames of these EtherTypes, tagged or not: names, numbers or a mix
    /// (`[EtherType::LLDP, EtherType::PTP]`, `&[0x88b5u16]`).
    #[must_use]
    pub fn ethertypes<T: Into<EtherType>>(mut self, types: impl IntoIterator<Item = T>) -> Config {
        self.filter = Filter::EtherTypes(types.into_iter().map(Into::into).collect());
        self
    }

    /// Install a filter.
    #[must_use]
    pub fn filter(mut self, filter: Filter) -> Config {
        self.filter = filter;
        self
    }

    /// Join a multicast group (any MAC with the group bit set).
    #[must_use]
    pub fn join(mut self, group: MacAddr) -> Config {
        if !self.multicast.contains(&group) {
            self.multicast.push(group);
        }
        self
    }

    /// Receive every multicast frame (on BSD this needs promiscuous mode, which it then enables).
    #[must_use]
    pub fn all_multicast(mut self, on: bool) -> Config {
        self.all_multicast = on;
        self
    }

    /// Receive frames addressed to anyone.
    #[must_use]
    pub fn promiscuous(mut self, on: bool) -> Config {
        self.promiscuous = on;
        self
    }

    /// How frames reach user space.
    #[must_use]
    pub fn rx_mode(mut self, mode: RxMode) -> Config {
        self.rx = mode;
        self
    }

    /// Share the interface's frames with the other sockets of a group, for example one per thread
    /// (Linux; opening fails elsewhere). Every member opens the same interface with the same
    /// [`Fanout`] and [`see_outgoing`](Config::see_outgoing); each should install the same filter.
    ///
    /// A member receives nothing until it has joined, so no frame is delivered twice while a group
    /// forms; a few frames the group already assigns to it may be missed in that instant.
    ///
    /// ```no_run
    /// use rawether::{Config, Fanout, FanoutMode};
    ///
    /// # fn main() -> std::io::Result<()> {
    /// let config = Config::new("eth0").fanout(Fanout::new(1, FanoutMode::Cpu));
    /// for _ in 0..4 {
    ///     let mut sock = config.open()?;
    ///     std::thread::spawn(move || while let Ok(_frame) = sock.recv(None) { /* ... */ });
    /// }
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn fanout(mut self, f: Fanout) -> Config {
        self.fanout = Some(f);
        self
    }

    /// Receive timestamps.
    #[must_use]
    pub fn timestamping(mut self, t: Timestamping) -> Config {
        self.timestamping = t;
        self
    }

    /// Transmit timestamps (Linux; off by default): every frame sent gets an identifier
    /// ([`Socket::next_tx_id`]), and [`Socket::tx_timestamp`] hands back when it left.
    /// [`Timestamping::Hardware`] uses the NIC's clock where it stamps transmitted frames, under
    /// the same never-lower rule as receive stamps; otherwise the kernel's.
    #[must_use]
    pub fn tx_timestamping(mut self, t: Timestamping) -> Config {
        self.tx_timestamping = t;
        self
    }

    /// `SO_PRIORITY` for frames sent (Linux): picks the traffic class and, through an egress
    /// QoS map, the VLAN PCP the kernel writes when it adds a tag.
    #[must_use]
    pub fn priority(mut self, priority: u32) -> Config {
        self.priority = Some(priority);
        self
    }

    /// Enable launch-time transmission.
    #[must_use]
    pub fn tx_time(mut self, t: TxTime) -> Config {
        self.tx_time = Some(t);
        self
    }

    /// `PACKET_QDISC_BYPASS` (Linux): frames skip the queueing discipline. Faster, but loses
    /// traffic shaping. Opening fails together with [`tx_time`](Config::tx_time), which needs one.
    #[must_use]
    pub fn qdisc_bypass(mut self, on: bool) -> Config {
        self.qdisc_bypass = on;
        self
    }

    /// Open the socket non-blocking: receives return `Ok(None)` at once when nothing is waiting.
    #[must_use]
    pub fn nonblocking(mut self, on: bool) -> Config {
        self.nonblocking = on;
        self
    }

    /// Put back an 802.1Q/802.1ad tag the driver stripped into metadata (default on).
    #[must_use]
    pub fn restore_vlan(mut self, on: bool) -> Config {
        self.restore_vlan = on;
        self
    }

    /// Also receive the frames this host sends on the interface (default off).
    #[must_use]
    pub fn see_outgoing(mut self, on: bool) -> Config {
        self.see_outgoing = on;
        self
    }

    /// Size of the kernel's receive buffer, in octets (default 1 MiB, at least 4 096).
    ///
    /// Linux: how much can wait on the plain path, in frames larger than a slot on the frame
    /// ring, and in unread transmit timestamps and reports. The rings' own size is in their
    /// geometry. Without `CAP_NET_ADMIN` the system caps it at `net.core.rmem_max`. macOS and
    /// FreeBSD: the BPF device's buffer, 2 MiB at most.
    #[must_use]
    pub fn buffer_size(mut self, octets: usize) -> Config {
        self.buffer_size = octets.max(4096);
        self
    }

    /// The interface name.
    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// Open the socket. Shorthand for [`Socket::open`].
    pub fn open(&self) -> io::Result<Socket> {
        Socket::open(self)
    }

    /// The filter program this configuration installs, if any.
    pub(crate) fn program(&self) -> io::Result<Option<Program>> {
        match &self.filter {
            Filter::All => Ok(None),
            Filter::EtherTypes(types) => Program::ethertypes(types.iter()).map(Some),
            Filter::Bpf(p) => Ok(Some(p.clone())),
        }
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.interface.is_empty() || self.interface.len() >= 16 || self.interface.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{:?} is not an interface name (1 to 15 octets, no NUL)", self.interface),
            ));
        }
        if let Some(m) = self.multicast.iter().find(|m| !m.is_multicast()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{m} is not a multicast address"),
            ));
        }
        if self.tx_time.is_some() && self.qdisc_bypass {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tx_time and qdisc_bypass exclude each other: launch times are kept by the queueing discipline that the bypass skips",
            ));
        }
        // The kernel counts frames in a `u32` and the mapping is `block_size × block_count`
        // octets: both must fit, on every pointer width.
        if let RxMode::BlockRing(r) = self.rx
            && (r.block_count == 0
                || !r.block_size.is_power_of_two()
                || r.frame_size < 128
                || r.frame_size > r.block_size
                || (r.block_size / r.frame_size).checked_mul(r.block_count).is_none()
                || (r.block_size as usize).checked_mul(r.block_count as usize).is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("ring geometry {r:?} is not usable"),
            ));
        }
        if let RxMode::FrameRing(f) = self.rx
            && (f.frame_count == 0
                || f.frame_size % 16 != 0
                || !(128..=65_536).contains(&f.frame_size)
                || (f.frame_size as usize)
                    .checked_mul(f.frame_count as usize)
                    .is_none_or(|n| n > u32::MAX as usize))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "frame ring geometry {f:?} is not usable (slots: a multiple of 16, 128 to 65 536 octets)"
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_configuration_is_checked_before_any_system_call() {
        assert!(Config::new("").validate().is_err());
        assert!(Config::new("a-name-that-is-too-long").validate().is_err());
        assert!(Config::new("eth0").join(MacAddr([0, 1, 2, 3, 4, 5])).validate().is_err(), "unicast group");
        assert!(Config::new("eth0").join(MacAddr([1, 0x80, 0xc2, 0, 0, 0xe])).validate().is_ok());
        let ring = BlockRingConfig { block_size: 1000, ..BlockRingConfig::default() };
        assert!(Config::new("eth0").rx_mode(RxMode::BlockRing(ring)).validate().is_err());
        // Sizes that overflow are refused before any system call.
        let huge =
            BlockRingConfig { block_size: 1 << 31, frame_size: 128, block_count: u32::MAX, retire_ms: 1 };
        assert!(Config::new("eth0").rx_mode(RxMode::BlockRing(huge)).validate().is_err());
        // Frame ring geometries that cannot work are refused up front.
        let frame = |frame_size, frame_count| {
            Config::new("eth0")
                .rx_mode(RxMode::FrameRing(FrameRingConfig { frame_size, frame_count }))
                .validate()
        };
        assert!(frame(2048, 4096).is_ok());
        assert!(frame(2050, 4096).is_err(), "not a multiple of 16");
        assert!(frame(64, 4096).is_err(), "too small");
        assert!(frame(1 << 17, 16).is_err(), "too large");
        assert!(frame(2048, 0).is_err(), "no slots");
        assert!(frame(65_536, u32::MAX).is_err(), "overflows");
        let none = BlockRingConfig { block_count: 0, ..BlockRingConfig::default() };
        assert!(Config::new("eth0").rx_mode(RxMode::BlockRing(none)).validate().is_err());
        assert!(Config::new("eth0").ethertypes::<EtherType>([]).program().is_err());
        assert!(Config::new("eth0").ethertypes([EtherType::LLDP]).program().expect("program").is_some());
        // Names, numbers and slices give the same program.
        let named =
            Config::new("eth0").ethertypes([EtherType::LLDP, EtherType::PTP]).program().expect("named");
        let numbered = Config::new("eth0").ethertypes([0x88ccu16, 0x88f7]).program().expect("numbered");
        assert_eq!(named, numbered);
    }

    #[test]
    fn joining_a_group_twice_joins_it_once() {
        let g = MacAddr([1, 0x80, 0xc2, 0, 0, 0xe]);
        assert_eq!(Config::new("eth0").join(g).join(g).multicast, vec![g]);
    }

    /// Threat model T-19.
    #[test]
    fn options_that_defeat_each_other_are_refused_naming_both() {
        let timed = Config::new("eth0").tx_time(TxTime::default());
        assert!(timed.validate().is_ok());
        let e = timed.qdisc_bypass(true).validate().expect_err("nothing would keep the launch time");
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains("tx_time") && e.to_string().contains("qdisc_bypass"), "{e}");
    }
}
