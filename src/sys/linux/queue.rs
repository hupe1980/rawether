//! The socket's own receive queue: every frame on the plain path, and on the frame ring the
//! frames that are larger than a slot.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, BorrowedFd};

use super::ring::stamp;
use super::{Delivery, Found, RESERVE, clock_now};
use crate::config::Clock;
use crate::packet::{Timestamp, TimestampSource};
use crate::ring::FrameMeta;
use crate::vlan;

/// The largest frame received whole: 64 KiB (the loopback MTU, and what receive offload merges
/// into) and its headers.
const FRAME_MAX: usize = (1 << 16) + 64;

#[derive(Debug)]
pub(super) struct Queue {
    /// Head-room for a VLAN tag, then one frame.
    pub(super) buf: Vec<u8>,
    /// Ancillary data for `recvmsg`; `u64` elements keep it aligned for `cmsghdr`.
    ctrl: [u64; 64],
    /// The socket's error, met while frames were still waiting. Linux reports it once, before
    /// the frames; it is kept until they have been delivered.
    pub(super) error: Option<io::Error>,
}

impl Queue {
    /// The queue, with a buffer unless the socket never reads from it (`used`).
    pub(super) fn new(used: bool) -> Queue {
        Queue { buf: vec![0; if used { RESERVE + FRAME_MAX } else { 0 }], ctrl: [0; 64], error: None }
    }

    /// `call` the kernel until it returns a length, or `None` when nothing is waiting. A
    /// pending error is set aside once: what was queued before it can still be read.
    fn read(&mut self, mut call: impl FnMut(&mut Queue) -> isize) -> Option<usize> {
        loop {
            if let Ok(n) = usize::try_from(call(self)) {
                return Some(n);
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock => return None,
                _ if self.error.is_some() => return None,
                _ => self.error = Some(e),
            }
        }
    }

    /// Read the copy of a frame that did not fit its slot; its whole length.
    pub(super) fn read_copy(&mut self, fd: BorrowedFd<'_>) -> Option<usize> {
        self.read(|q| {
            let room = &mut q.buf[RESERVE..];
            // SAFETY: the kernel writes at most `room.len()` octets into `room`, which is live.
            unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    room.as_mut_ptr().cast(),
                    room.len(),
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                )
            }
        })
    }

    /// Describe the copy just read, of `len` octets, with what its slot's header says.
    pub(super) fn deliver_copy(&mut self, len: usize, meta: &FrameMeta, d: Delivery) -> Found {
        self.deliver(len, meta.len, meta.stripped_vlan(), stamp(meta, d), d)
    }

    /// Describe the frame in `buf`, `len` octets long as read and `wire` on the wire, putting a
    /// stripped tag back if asked to.
    fn deliver(
        &mut self,
        len: usize,
        wire: usize,
        tag: Option<(u16, u16)>,
        timestamp: Option<Timestamp>,
        d: Delivery,
    ) -> Found {
        let captured = len.min(self.buf.len() - RESERVE);
        let mut found = Found {
            queued: true,
            start: RESERVE,
            len: captured,
            original_len: wire.max(captured),
            timestamp,
            vlan_restored: false,
        };
        if d.restore_vlan
            && let Some((tpid, tci)) = tag
            && let Some((start, tagged)) = vlan::reinsert(&mut self.buf, RESERVE, captured, tpid, tci)
        {
            (found.start, found.len) = (start, tagged);
            found.original_len += RESERVE;
            found.vlan_restored = true;
        }
        found
    }

    /// The next frame waiting, on the plain path.
    pub(super) fn next(&mut self, d: Delivery, fd: BorrowedFd<'_>) -> Option<Found> {
        loop {
            // SAFETY: all-zero values are valid for these C structs of integers and pointers.
            let (mut from, mut msg): (libc::sockaddr_ll, libc::msghdr) = unsafe { (zeroed(), zeroed()) };
            let n = self.read(|q| {
                let room = &mut q.buf[RESERVE..];
                let mut iov = libc::iovec { iov_base: room.as_mut_ptr().cast(), iov_len: room.len() };
                msg.msg_name = (&raw mut from).cast();
                msg.msg_namelen = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                msg.msg_iov = &raw mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = q.ctrl.as_mut_ptr().cast();
                msg.msg_controllen = size_of::<[u64; 64]>() as _;
                // SAFETY: `msg` points at live buffers (`from`, `iov` → `buf`, `ctrl`) whose sizes
                // it states; the kernel writes only inside them.
                unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut msg, libc::MSG_TRUNC | libc::MSG_DONTWAIT) }
            })?;
            if !d.own_frames && from.sll_pkttype == libc::PACKET_OUTGOING {
                continue;
            }
            let (mut tag, mut timestamp, mut wire) = (None, None, n);
            for_each_cmsg(&msg, |level, kind, c| {
                if level == libc::SOL_PACKET && kind == libc::PACKET_AUXDATA {
                    // SAFETY: `c` is a header inside `msg`'s control buffer.
                    let Some(aux) = (unsafe { cmsg_payload::<libc::tpacket_auxdata>(&msg, c) }) else {
                        return;
                    };
                    // A filter's snap length trims the frame before `recvmsg` sees it, so the
                    // length returned would report the trimmed size.
                    wire = aux.tp_len as usize;
                    tag = crate::ring::stripped_vlan(aux.tp_status, aux.tp_vlan_tpid, aux.tp_vlan_tci);
                } else if level == libc::SOL_SOCKET && kind == libc::SCM_TIMESTAMPING {
                    // SAFETY: as above.
                    let stamps = unsafe { cmsg_payload::<[libc::timespec; 3]>(&msg, c) };
                    timestamp = stamps.as_ref().and_then(pick_timestamp);
                }
            });
            let timestamp = if d.timestamps { timestamp.or_else(read_now) } else { None };
            return Some(self.deliver(n, wire, tag, timestamp, d));
        }
    }
}

/// The time rawether read a frame the kernel had not stamped.
fn read_now() -> Option<Timestamp> {
    clock_now(Clock::Realtime).ok().map(|t| Timestamp {
        secs: t.as_secs() as i64,
        nanos: t.subsec_nanos(),
        source: TimestampSource::User,
    })
}

/// Prefer the raw hardware stamp (`[2]`), else the software one (`[0]`).
pub(super) fn pick_timestamp(ts: &[libc::timespec; 3]) -> Option<Timestamp> {
    #[allow(clippy::useless_conversion)] // `time_t` is 32-bit on some targets
    let mk =
        |t: &libc::timespec, source| Timestamp { secs: i64::from(t.tv_sec), nanos: t.tv_nsec as u32, source };
    if ts[2].tv_sec != 0 || ts[2].tv_nsec != 0 {
        Some(mk(&ts[2], TimestampSource::Hardware))
    } else if ts[0].tv_sec != 0 || ts[0].tv_nsec != 0 {
        Some(mk(&ts[0], TimestampSource::Software))
    } else {
        None
    }
}

/// Call `f(level, type, header)` for every control message in `msg`. A truncated control buffer
/// may cut a message short: then none is used.
pub(super) fn for_each_cmsg(
    msg: &libc::msghdr,
    mut f: impl FnMut(libc::c_int, libc::c_int, *const libc::cmsghdr),
) {
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return;
    }
    // SAFETY: the kernel filled the control buffer `msg` points at and set `msg_controllen`.
    let mut c = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !c.is_null() {
        // SAFETY: `c` is a header CMSG_FIRSTHDR/CMSG_NXTHDR returned inside the control buffer.
        let (level, kind) = unsafe { ((*c).cmsg_level, (*c).cmsg_type) };
        f(level, kind, c);
        // SAFETY: as above.
        c = unsafe { libc::CMSG_NXTHDR(msg, c) };
    }
}

/// The payload of control message `c` as a `T`, if the message holds a whole one inside `msg`'s
/// control buffer.
///
/// # Safety
///
/// `c` must be a header that `CMSG_FIRSTHDR`/`CMSG_NXTHDR` returned for `msg`.
#[allow(clippy::unnecessary_cast)] // `cmsg_len` and `msg_controllen` are `u32` on musl
pub(super) unsafe fn cmsg_payload<T>(msg: &libc::msghdr, c: *const libc::cmsghdr) -> Option<T> {
    // SAFETY: pure size computation.
    let need = unsafe { libc::CMSG_LEN(size_of::<T>() as u32) } as usize;
    // SAFETY: the caller guarantees `c` is a header inside the control buffer.
    let (len, data) = unsafe { ((*c).cmsg_len as usize, libc::CMSG_DATA(c)) };
    let end = (data as usize).checked_add(size_of::<T>())?;
    let limit = (msg.msg_control as usize).checked_add(msg.msg_controllen as usize)?;
    if len < need || end > limit {
        return None;
    }
    // SAFETY: `size_of::<T>()` octets from `data` lie inside the control buffer (checked) and
    // inside this message (`cmsg_len`); the payload may be unaligned.
    Some(unsafe { data.cast::<T>().read_unaligned() })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Threat model T-14: a control message shorter than its payload type is skipped.
    #[test]
    fn a_short_control_message_is_skipped() {
        let mut ctrl = [0u64; 16];
        // SAFETY: all-zero is a valid `msghdr`.
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_control = ctrl.as_mut_ptr().cast();
        msg.msg_controllen = size_of::<[u64; 16]>() as _;
        // SAFETY: the buffer holds at least one header.
        let c = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        assert!(!c.is_null());
        // SAFETY: `c` points at the start of `ctrl`, which is large enough for a header.
        unsafe {
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_TIMESTAMPING;
            (*c).cmsg_len = libc::CMSG_LEN(4) as _;
        }
        // SAFETY: `c` came from CMSG_FIRSTHDR for `msg`.
        assert!(unsafe { cmsg_payload::<[libc::timespec; 3]>(&msg, c) }.is_none());
        // SAFETY: as above.
        unsafe { (*c).cmsg_len = libc::CMSG_LEN(size_of::<[libc::timespec; 3]>() as u32) as _ };
        // SAFETY: as above.
        assert!(unsafe { cmsg_payload::<[libc::timespec; 3]>(&msg, c) }.is_some());
    }
}
