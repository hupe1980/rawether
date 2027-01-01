//! Sending, and what the kernel reports back about frames sent.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant};

use super::queue::{cmsg_payload, for_each_cmsg, pick_timestamp};
use super::{Inner, Ready, deadline, wait};
use crate::config::Timestamping;
use crate::packet::{TxErrors, TxTimestamp};

/// `PACKET_TX_TIMESTAMP` (`<linux/if_packet.h>`): the control message carrying error-queue
/// reports on a packet socket. Not exported by `libc`.
const PACKET_TX_TIMESTAMP: libc::c_int = 16;
/// `SO_EE_ORIGIN_TXTIME` and its codes (`<linux/errqueue.h>`). Not exported by `libc`.
const SO_EE_ORIGIN_TXTIME: u8 = 6;
const SO_EE_CODE_TXTIME_INVALID_PARAM: u8 = 1;
const SO_EE_CODE_TXTIME_MISSED: u8 = 2;
/// `SCM_TS_OPT_ID` (`<asm-generic/socket.h>`, Linux 6.13): the transmit timestamp id of one
/// send. Not exported by `libc`.
const SCM_TS_OPT_ID: libc::c_int = 81;
/// `SCM_TSTAMP_SND`: a report that the frame left (`ee_info`).
const SCM_TSTAMP_SND: u32 = 0;
/// Unread transmit timestamps kept per socket.
pub(super) const TX_QUEUE: usize = 1024;
/// Frames handed to `sendmmsg` per system call.
const BATCH: usize = 64;

/// How transmit timestamp ids are assigned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdMode {
    /// rawether passes each id with `SCM_TS_OPT_ID`; not yet accepted by the kernel.
    Explicit,
    /// The kernel accepted an explicit id: ids are exact.
    Confirmed,
    /// The kernel (before 6.13) rejected `SCM_TS_OPT_ID`: it numbers frames itself.
    Implicit,
}

/// One frame to send and its launch time, if it has one.
type Timed<'a> = (&'a [u8], Option<u64>);

impl Inner {
    pub(crate) fn send(&self, frame: &[u8]) -> io::Result<()> {
        self.transmit::<1>(1, |_| (frame, None)).map(|_| ())
    }

    pub(crate) fn send_at(&self, frame: &[u8], launch_ns: u64) -> io::Result<()> {
        self.needs_tx_time()?;
        self.transmit::<1>(1, |_| (frame, Some(launch_ns))).map(|_| ())
    }

    pub(crate) fn send_batch(&self, frames: &[&[u8]]) -> io::Result<usize> {
        self.transmit::<BATCH>(frames.len(), |k| (frames[k], None))
    }

    pub(crate) fn send_batch_at(&self, frames: &[(&[u8], u64)]) -> io::Result<usize> {
        self.needs_tx_time()?;
        self.transmit::<BATCH>(frames.len(), |k| (frames[k].0, Some(frames[k].1)))
    }

    fn needs_tx_time(&self) -> io::Result<()> {
        if self.tx_time.is_some() {
            return Ok(());
        }
        Err(io::Error::new(io::ErrorKind::InvalidInput, "launch times need Config::tx_time"))
    }

    /// Send `n` frames, `N` to a system call, numbering them if they are timestamped. How many
    /// were sent, or the system's error if none was.
    fn transmit<'a, const N: usize>(
        &self,
        n: usize,
        frame: impl Fn(usize) -> Timed<'a>,
    ) -> io::Result<usize> {
        if self.tx_timestamping == Timestamping::Off {
            return self.sendmmsg::<N>(n, &frame, None);
        }
        let base = self.next_id.get();
        let mode = self.id_mode.get();
        let mut r = self.sendmmsg::<N>(n, &frame, (mode != IdMode::Implicit).then_some(base));
        if mode == IdMode::Explicit {
            match &r {
                // Before Linux 6.13 the kernel rejects SCM_TS_OPT_ID before building the frame:
                // send again without it; if that works, the kernel numbers frames itself.
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                    r = self.sendmmsg::<N>(n, &frame, None);
                    if r.is_ok() {
                        self.id_mode.set(IdMode::Implicit);
                    }
                }
                Ok(sent) if *sent > 0 => self.id_mode.set(IdMode::Confirmed),
                _ => {}
            }
        }
        if let Ok(sent) = &r {
            self.next_id.set(base.wrapping_add(*sent as u32));
        }
        r
    }

    /// The system calls of [`transmit`](Self::transmit): each frame with its own launch time and,
    /// counting from `ids`, its own timestamp id.
    fn sendmmsg<'a, const N: usize>(
        &self,
        n: usize,
        frame: &impl Fn(usize) -> Timed<'a>,
        ids: Option<u32>,
    ) -> io::Result<usize> {
        let mut sent = 0;
        while sent < n {
            let count = N.min(n - sent);
            // SAFETY: all-zero values are valid for `iovec` and `mmsghdr`.
            let (mut iovs, mut msgs): ([libc::iovec; N], [libc::mmsghdr; N]) =
                unsafe { (zeroed(), zeroed()) };
            let mut ctrls = [[0u64; 6]; N];
            for k in 0..count {
                let (data, launch) = frame(sent + k);
                iovs[k] = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
                let msg = &mut msgs[k].msg_hdr;
                msg.msg_iov = &raw mut iovs[k];
                msg.msg_iovlen = 1;
                send_cmsgs(msg, &mut ctrls[k], launch, ids.map(|base| base.wrapping_add((sent + k) as u32)));
            }
            // SAFETY: the first `count` headers are initialised and point at live iovecs (the
            // caller's frames) and control buffers, which the kernel only reads. The socket is
            // bound, so no address is needed.
            let r =
                unsafe { libc::sendmmsg(self.fd.as_raw_fd(), msgs.as_mut_ptr(), count as libc::c_uint, 0) };
            if let Ok(r) = usize::try_from(r) {
                // If fewer than asked for, the next call starts with the frame that failed and
                // gets its error.
                sent += r;
                continue;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return if sent > 0 { Ok(sent) } else { Err(e) };
            }
        }
        Ok(sent)
    }

    pub(crate) fn next_tx_id(&self) -> u32 {
        self.next_id.get()
    }

    pub(crate) fn tx_timestamp(&mut self, timeout: Option<Duration>) -> io::Result<Option<TxTimestamp>> {
        if self.tx_timestamping == Timestamping::Off {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transmit timestamps are off: turn them on with Config::tx_timestamping",
            ));
        }
        let timeout = if self.nonblocking { Some(Duration::ZERO) } else { timeout };
        let deadline = deadline(timeout);
        loop {
            if let Some(t) = self.tx_stamps.pop_front() {
                return Ok(Some(t));
            }
            if self.drain_error_queue()? > 0 {
                continue;
            }
            let remaining = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if remaining == Some(Duration::ZERO) {
                return Ok(None);
            }
            // Events 0: woken by the error queue only, not by frames waiting to be received.
            match wait(self.fd.as_fd(), remaining, 0)? {
                Ready::Timeout => return Ok(None),
                Ready::Readable | Ready::Error => {
                    self.on_socket_error()?;
                    if let Some(e) = self.queue.error.take() {
                        return Err(self.link_error(&e));
                    }
                }
            }
        }
    }

    pub(crate) fn tx_errors(&mut self) -> io::Result<TxErrors> {
        self.drain_error_queue()?;
        Ok(std::mem::take(&mut self.tx_pending))
    }

    /// Read every report waiting on the error queue: transmit timestamps into `tx_stamps`,
    /// launch-time drops into `tx_pending`. Returns how many reports were read.
    pub(super) fn drain_error_queue(&mut self) -> io::Result<u64> {
        let mut read = 0;
        loop {
            let mut data = [0u8; 64];
            let mut ctrl = [0u64; 32];
            let mut iov = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
            // SAFETY: all-zero is a valid `msghdr`.
            let mut msg: libc::msghdr = unsafe { zeroed() };
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = ctrl.as_mut_ptr().cast();
            msg.msg_controllen = size_of::<[u64; 32]>() as _;
            // SAFETY: `msg` describes live local buffers of the stated sizes.
            let n = unsafe {
                libc::recvmsg(self.fd.as_raw_fd(), &raw mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT)
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::WouldBlock => return Ok(read),
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(io::Error::new(e.kind(), format!("error queue: {e}"))),
                }
            }
            read += 1;
            let (mut stamps, mut report) = (None, None);
            for_each_cmsg(&msg, |level, kind, c| {
                if level == libc::SOL_PACKET && kind == PACKET_TX_TIMESTAMP {
                    // SAFETY: `c` is a header inside `msg`'s control buffer.
                    report = unsafe { cmsg_payload::<libc::sock_extended_err>(&msg, c) };
                } else if level == libc::SOL_SOCKET && kind == libc::SCM_TIMESTAMPING {
                    // SAFETY: as above.
                    stamps = unsafe { cmsg_payload::<[libc::timespec; 3]>(&msg, c) };
                }
            });
            let Some(ee) = report else { continue };
            match classify(ee.ee_origin, ee.ee_code, ee.ee_info, ee.ee_data) {
                Report::Missed => self.tx_pending.missed += 1,
                Report::Invalid => self.tx_pending.invalid += 1,
                Report::Sent(id) => {
                    if let Some(timestamp) = stamps.as_ref().and_then(pick_timestamp) {
                        self.push_stamp(TxTimestamp { id, timestamp });
                    }
                }
                Report::Other => {}
            }
        }
    }

    /// Keep a transmit timestamp for `tx_timestamp`, dropping the oldest when full.
    fn push_stamp(&mut self, t: TxTimestamp) {
        if self.tx_timestamping == Timestamping::Off {
            return;
        }
        if self.tx_stamps.len() == TX_QUEUE {
            self.tx_stamps.pop_front();
            self.tx_pending.timestamps_lost += 1;
        }
        self.tx_stamps.push_back(t);
    }
}

/// What one error-queue report is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Report {
    /// A launch time missed after the qdisc accepted the frame.
    Missed,
    /// A launch time the qdisc refused.
    Invalid,
    /// The frame with this id left; the timestamp travels in `SCM_TIMESTAMPING`.
    Sent(u32),
    /// Anything else (other timestamp kinds, other origins): not ours.
    Other,
}

/// Classify a `sock_extended_err` by origin, code, info and data.
fn classify(origin: u8, code: u8, info: u32, data: u32) -> Report {
    match origin {
        SO_EE_ORIGIN_TXTIME => match code {
            SO_EE_CODE_TXTIME_MISSED => Report::Missed,
            SO_EE_CODE_TXTIME_INVALID_PARAM => Report::Invalid,
            _ => Report::Other,
        },
        libc::SO_EE_ORIGIN_TIMESTAMPING if info == SCM_TSTAMP_SND => Report::Sent(data),
        _ => Report::Other,
    }
}

/// Control messages for one send, in `ctrl`: a launch time (`SCM_TXTIME`) and/or a transmit
/// timestamp id (`SCM_TS_OPT_ID`). None leaves `msg` without control data.
fn send_cmsgs(msg: &mut libc::msghdr, ctrl: &mut [u64; 6], launch: Option<u64>, id: Option<u32>) {
    // SAFETY: CMSG_SPACE is a pure size computation.
    let space = |n: usize| unsafe { libc::CMSG_SPACE(n as u32) } as usize;
    let len = launch.map_or(0, |_| space(size_of::<u64>())) + id.map_or(0, |_| space(size_of::<u32>()));
    if len == 0 {
        return;
    }
    msg.msg_control = ctrl.as_mut_ptr().cast();
    msg.msg_controllen = len as _;
    // SAFETY: `ctrl` holds 48 octets (≥ CMSG_SPACE(8) + CMSG_SPACE(4) = 48 on 64-bit, less on
    // 32-bit), is zeroed and u64-aligned; each header and payload is written inside the first
    // `msg_controllen` octets, and CMSG_NXTHDR stays inside them. The kernel only reads it.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(msg);
        if let Some(t) = launch
            && !c.is_null()
        {
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_TXTIME;
            (*c).cmsg_len = libc::CMSG_LEN(size_of::<u64>() as u32) as _;
            libc::CMSG_DATA(c).cast::<u64>().write_unaligned(t);
            c = libc::CMSG_NXTHDR(msg, c);
        }
        if let Some(i) = id
            && !c.is_null()
        {
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = SCM_TS_OPT_ID;
            (*c).cmsg_len = libc::CMSG_LEN(size_of::<u32>() as u32) as _;
            libc::CMSG_DATA(c).cast::<u32>().write_unaligned(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Launch-time reports by reason, transmit timestamps by id, anything else ignored.
    #[test]
    fn only_launch_time_reports_are_counted() {
        assert_eq!(classify(SO_EE_ORIGIN_TXTIME, SO_EE_CODE_TXTIME_MISSED, 0, 0), Report::Missed);
        assert_eq!(classify(SO_EE_ORIGIN_TXTIME, SO_EE_CODE_TXTIME_INVALID_PARAM, 0, 0), Report::Invalid);
        assert_eq!(classify(libc::SO_EE_ORIGIN_TIMESTAMPING, 0, SCM_TSTAMP_SND, 41), Report::Sent(41));
        assert_eq!(classify(libc::SO_EE_ORIGIN_TIMESTAMPING, 0, 1, 41), Report::Other, "SCM_TSTAMP_SCHED");
        assert_eq!(classify(libc::SO_EE_ORIGIN_LOCAL, SO_EE_CODE_TXTIME_MISSED, 0, 0), Report::Other);
    }

    /// A launch time and an id share one control buffer.
    #[test]
    fn a_launch_time_and_an_id_fit_one_control_buffer() {
        let mut ctrl = [0u64; 6];
        // SAFETY: all-zero is a valid `msghdr`.
        let mut msg: libc::msghdr = unsafe { zeroed() };
        send_cmsgs(&mut msg, &mut ctrl, Some(7), Some(9));
        // SAFETY: `msg` points at `ctrl`, which `send_cmsgs` filled with two messages.
        unsafe {
            let a = libc::CMSG_FIRSTHDR(&raw const msg);
            assert_eq!(((*a).cmsg_type, cmsg_payload::<u64>(&msg, a)), (libc::SCM_TXTIME, Some(7)));
            let b = libc::CMSG_NXTHDR(&raw const msg, a);
            assert_eq!(((*b).cmsg_type, cmsg_payload::<u32>(&msg, b)), (SCM_TS_OPT_ID, Some(9)));
        }
        // SAFETY: all-zero is a valid `msghdr`.
        let mut none: libc::msghdr = unsafe { zeroed() };
        send_cmsgs(&mut none, &mut ctrl, None, None);
        assert!(none.msg_control.is_null());
    }
}
