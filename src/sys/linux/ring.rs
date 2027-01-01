//! The receive rings: memory the kernel writes frames into and rawether reads them from.

use std::io;
use std::mem::zeroed;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};

use super::queue::Queue;
use super::{Delivery, Found, RESERVE, last_error, setopt};
use crate::config::{BlockRingConfig, FrameRingConfig};
use crate::packet::{Timestamp, TimestampSource};
use crate::ring::{self, Cursor, FrameMeta};
use crate::vlan;

/// `enum tpacket_versions`, not exported by `libc`.
const TPACKET_V2: libc::c_int = 1;
const TPACKET_V3: libc::c_int = 2;
/// The size of the `sockaddr_ll` that follows a frame header.
const SLL: usize = 20;

/// Memory shared with the kernel, unmapped on drop.
pub(super) struct Mapping {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: the mapping belongs to this value alone (it is created and unmapped by it, and the
// socket that owns it is not shared), so moving it to another thread moves sole ownership.
unsafe impl Send for Mapping {}

impl Mapping {
    /// Map the ring of `len` octets the kernel just allocated for `fd`: locked where the limit
    /// allows, unlocked otherwise.
    fn new(fd: &OwnedFd, len: usize) -> io::Result<Mapping> {
        let map = |flags| {
            // SAFETY: mapping the ring the kernel just allocated for this socket; the result is
            // checked against MAP_FAILED below.
            unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    flags,
                    fd.as_raw_fd(),
                    0,
                )
            }
        };
        let mut p = map(libc::MAP_SHARED | libc::MAP_LOCKED);
        if p == libc::MAP_FAILED {
            p = map(libc::MAP_SHARED);
        }
        match NonNull::new(p.cast::<u8>()).filter(|_| p != libc::MAP_FAILED) {
            Some(base) => Ok(Mapping { base, len }),
            None => Err(last_error("mmap of the receive ring")),
        }
    }

    /// The status word at `offset`, which the kernel and this process hand over to each other.
    #[allow(clippy::cast_ptr_alignment)] // checked
    fn status(&self, offset: usize) -> &AtomicU32 {
        assert!(offset + 4 <= self.len && offset.is_multiple_of(4));
        // SAFETY: the word lies inside the page-aligned mapping and is 4-aligned (both checked),
        // and the kernel accesses it atomically too, so viewing it as an `AtomicU32` for the
        // mapping's lifetime is sound.
        unsafe { &*self.base.as_ptr().add(offset).cast::<AtomicU32>() }
    }

    /// `len` octets from `start`.
    ///
    /// # Safety
    ///
    /// They must lie in a block or slot that the kernel has handed over (`TP_STATUS_USER` seen
    /// with acquire ordering) and that stays unreleased while the slice lives: the kernel does not
    /// write it then.
    pub(super) unsafe fn slice(&self, start: usize, len: usize) -> &[u8] {
        assert!(start <= self.len && len <= self.len - start);
        // SAFETY: inside the mapping (checked); not written meanwhile (the caller's promise).
        unsafe { std::slice::from_raw_parts(self.base.as_ptr().add(start), len) }
    }

    /// `len` octets from `start`, mutably.
    ///
    /// # Safety
    ///
    /// As for [`slice`](Self::slice).
    unsafe fn slice_mut(&mut self, start: usize, len: usize) -> &mut [u8] {
        assert!(start <= self.len && len <= self.len - start);
        // SAFETY: inside the mapping (checked); the kernel neither reads nor writes it meanwhile
        // (the caller's promise), and `&mut self` keeps the slice unique on our side.
        unsafe { std::slice::from_raw_parts_mut(self.base.as_ptr().add(start), len) }
    }

    /// Describe the frame whose header of `header` octets is at `at`, putting a stripped tag
    /// back if asked to.
    ///
    /// # Safety
    ///
    /// As for [`slice`](Self::slice), for the whole frame `meta` describes.
    unsafe fn deliver(&mut self, at: usize, header: usize, meta: &FrameMeta, d: Delivery) -> Found {
        let (start, len) = (at + meta.mac, meta.snaplen);
        let mut found = Found {
            queued: false,
            start,
            len,
            original_len: meta.len,
            timestamp: stamp(meta, d),
            vlan_restored: false,
        };
        // The tag goes into the reserved octets in front of the frame, after the header and its
        // `sockaddr_ll`.
        if d.restore_vlan
            && meta.mac >= header + SLL + RESERVE
            && let Some((tpid, tci)) = meta.stripped_vlan()
        {
            // SAFETY: the frame and its head-room lie in the same block or slot (the caller's
            // promise and the check above).
            let region = unsafe { self.slice_mut(start - RESERVE, len + RESERVE) };
            if let Some((_, tagged)) = vlan::reinsert(region, RESERVE, len, tpid, tci) {
                found.start -= RESERVE;
                found.len = tagged;
                found.original_len += RESERVE;
                found.vlan_restored = true;
            }
        }
        found
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `base` and `len` are exactly what `mmap` was given and returned, and nothing
        // borrows the mapping any more.
        unsafe {
            libc::munmap(self.base.as_ptr().cast(), self.len);
        }
    }
}

/// The timestamp the kernel wrote into a ring header.
pub(super) fn stamp(meta: &FrameMeta, d: Delivery) -> Option<Timestamp> {
    d.timestamps.then(|| Timestamp {
        secs: i64::from(meta.sec),
        nanos: meta.nsec,
        source: if meta.status & ring::status::TS_RAW_HARDWARE != 0 {
            TimestampSource::Hardware
        } else {
            TimestampSource::Software
        },
    })
}

/// The block ring (TPACKET_V3): the kernel packs frames into a block and hands over whole blocks.
pub(super) struct BlockRing {
    pub(super) map: Mapping,
    block_size: usize,
    blocks: usize,
    /// The block being read or waited for, and where in it, once the kernel has handed it over.
    current: usize,
    cursor: Option<Cursor>,
}

impl BlockRing {
    pub(super) fn open(fd: &OwnedFd, r: BlockRingConfig, hardware: bool) -> io::Result<BlockRing> {
        let block_size = r.block_size as usize;
        if !block_size.is_multiple_of(page_size()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ring block size must be a multiple of the page size",
            ));
        }
        let frame_size = (r.frame_size + 15) & !15;
        let too_large =
            || io::Error::new(io::ErrorKind::InvalidInput, format!("ring geometry {r:?} is too large"));
        let frames = (r.block_size / frame_size).checked_mul(r.block_count).ok_or_else(too_large)?;
        let len = block_size.checked_mul(r.block_count as usize).ok_or_else(too_large)?;
        prepare(fd, TPACKET_V3, hardware)?;
        let req = libc::tpacket_req3 {
            tp_block_size: r.block_size,
            tp_block_nr: r.block_count,
            tp_frame_size: frame_size,
            tp_frame_nr: frames,
            tp_retire_blk_tov: r.retire_ms,
            tp_sizeof_priv: 0,
            tp_feature_req_word: 0,
        };
        let map = allocate(fd, &req, len)?;
        Ok(BlockRing { map, block_size, blocks: r.block_count as usize, current: 0, cursor: None })
    }

    /// The next frame already handed over.
    pub(super) fn next(&mut self, d: Delivery) -> Option<Found> {
        loop {
            let base = self.current * self.block_size;
            if self.cursor.is_none() {
                let status = self.map.status(base + ring::block::STATUS).load(Ordering::Acquire);
                if status & ring::status::USER == 0 {
                    return None;
                }
            }
            // SAFETY: the block was handed over (seen now, or when the cursor was made) and is
            // released only below, where no slice of it is left.
            let block = unsafe { self.map.slice(base, self.block_size) };
            let mut cursor = self.cursor.or_else(|| Cursor::start(block));
            let next = cursor.as_mut().and_then(|c| {
                std::iter::from_fn(|| c.next(block))
                    .find(|(at, _)| d.own_frames || !is_own(block, at + ring::frame::SLL_PKTTYPE))
            });
            self.cursor = cursor;
            if let Some((at, meta)) = next {
                // SAFETY: as above; the cursor checked that the frame lies inside the block.
                return Some(unsafe { self.map.deliver(base + at, ring::frame::HDR, &meta, d) });
            }
            // The block is exhausted: hand it back and move on.
            self.cursor = None;
            self.map.status(base + ring::block::STATUS).store(libc::TP_STATUS_KERNEL, Ordering::Release);
            self.current = (self.current + 1) % self.blocks;
        }
    }
}

/// The frame ring (TPACKET_V2): one slot per frame, handed over as the frame arrives.
pub(super) struct FrameRing {
    pub(super) map: Mapping,
    block_size: usize,
    frame_size: usize,
    per_block: usize,
    frames: usize,
    /// The slot to read next, or the one handed out by the last receive.
    current: usize,
    /// Whether `current` was handed out: the next receive returns it to the kernel.
    held: bool,
}

impl FrameRing {
    /// A ring in blocks of 64 KiB (at least a page), as many slots per block as fit, and enough
    /// blocks for `f.frame_count` slots.
    pub(super) fn open(fd: &OwnedFd, f: FrameRingConfig, hardware: bool) -> io::Result<FrameRing> {
        let frame_size = f.frame_size as usize;
        let block_size = frame_size.max(1 << 16).next_multiple_of(page_size());
        let per_block = block_size / frame_size;
        let blocks = (f.frame_count as usize).div_ceil(per_block);
        let frames = per_block * blocks;
        let too_large =
            || io::Error::new(io::ErrorKind::InvalidInput, format!("frame ring geometry {f:?} is too large"));
        let len = block_size.checked_mul(blocks).ok_or_else(too_large)?;
        let req = libc::tpacket_req {
            tp_block_size: u32::try_from(block_size).map_err(|_| too_large())?,
            tp_block_nr: u32::try_from(blocks).map_err(|_| too_large())?,
            tp_frame_size: f.frame_size,
            tp_frame_nr: u32::try_from(frames).map_err(|_| too_large())?,
        };
        prepare(fd, TPACKET_V2, hardware)?;
        // A frame that does not fit its slot is queued on the socket as well, whole.
        setopt(fd, libc::SOL_PACKET, libc::PACKET_COPY_THRESH, &1 as &libc::c_int, "PACKET_COPY_THRESH")?;
        let map = allocate(fd, &req, len)?;
        Ok(FrameRing { map, block_size, frame_size, per_block, frames, current: 0, held: false })
    }

    /// Where slot `i` starts in the mapping.
    fn offset(&self, i: usize) -> usize {
        (i / self.per_block) * self.block_size + (i % self.per_block) * self.frame_size
    }

    /// The next frame already handed over, from its slot or, if it did not fit, from the socket's
    /// queue.
    pub(super) fn next(&mut self, d: Delivery, fd: BorrowedFd<'_>, queue: &mut Queue) -> Option<Found> {
        loop {
            let mut at = self.offset(self.current);
            if self.held {
                self.map.status(at + ring::frame2::STATUS).store(libc::TP_STATUS_KERNEL, Ordering::Release);
                self.current = (self.current + 1) % self.frames;
                self.held = false;
                at = self.offset(self.current);
            }
            let status = self.map.status(at + ring::frame2::STATUS).load(Ordering::Acquire);
            if status & ring::status::USER == 0 {
                return None;
            }
            self.held = true;
            // Every copy is read with its slot, also when the slot is skipped below: a copy left
            // behind would be taken for a later frame's.
            let copied = if status & libc::TP_STATUS_COPY == 0 { None } else { queue.read_copy(fd) };
            // SAFETY: the slot was just handed over and is released by the next call only.
            let slot = unsafe { self.map.slice(at, self.frame_size) };
            let Some(meta) = FrameMeta::read_v2(slot) else { continue };
            if !d.own_frames && is_own(slot, ring::frame2::SLL_PKTTYPE) {
                continue;
            }
            return Some(match copied {
                Some(len) => queue.deliver_copy(len, &meta, d),
                // SAFETY: as above; `read_v2` checked that the frame lies inside the slot.
                None => unsafe { self.map.deliver(at, ring::frame2::HDR, &meta, d) },
            });
        }
    }
}

impl std::fmt::Debug for BlockRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockRing")
            .field("block_size", &self.block_size)
            .field("blocks", &self.blocks)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for FrameRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameRing")
            .field("frame_size", &self.frame_size)
            .field("frames", &self.frames)
            .finish_non_exhaustive()
    }
}

/// Whether the packet type at `at` says that this host sent the frame.
fn is_own(block: &[u8], at: usize) -> bool {
    block.get(at) == Some(&libc::PACKET_OUTGOING)
}

fn page_size() -> usize {
    // SAFETY: sysconf is a plain query.
    usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096)
}

/// What both rings set before they are allocated.
fn prepare(fd: &OwnedFd, version: libc::c_int, hardware: bool) -> io::Result<()> {
    setopt(fd, libc::SOL_PACKET, libc::PACKET_VERSION, &version, "PACKET_VERSION")?;
    setopt(fd, libc::SOL_PACKET, libc::PACKET_RESERVE, &(RESERVE as libc::c_uint), "PACKET_RESERVE")?;
    if hardware {
        let raw = libc::SOF_TIMESTAMPING_RAW_HARDWARE as libc::c_int;
        let _ = setopt(fd, libc::SOL_PACKET, libc::PACKET_TIMESTAMP, &raw, "PACKET_TIMESTAMP");
    }
    Ok(())
}

/// Allocate the ring `req` (a `tpacket_req` or `tpacket_req3`) describes and map its `len` octets.
fn allocate<T>(fd: &OwnedFd, req: &T, len: usize) -> io::Result<Mapping> {
    setopt(fd, libc::SOL_PACKET, libc::PACKET_RX_RING, req, "PACKET_RX_RING")?;
    Mapping::new(fd, len).inspect_err(|_| {
        // Without the mapping the ring must go, or frames would vanish into it.
        // SAFETY: all-zero is a valid request of either kind; a zero block count frees the ring.
        let off: T = unsafe { zeroed() };
        let _ = setopt(fd, libc::SOL_PACKET, libc::PACKET_RX_RING, &off, "PACKET_RX_RING off");
    })
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;

    use super::*;
    use crate::ring::{frame2, status};

    const SLOT: usize = 256;

    /// A frame ring of four slots in private memory, where the test plays the kernel.
    fn ring() -> FrameRing {
        let len = 4096;
        // SAFETY: a new private anonymous mapping; the result is checked.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        let map = Mapping { base: NonNull::new(p.cast()).expect("mapped"), len };
        FrameRing { map, block_size: len, frame_size: SLOT, per_block: 4, frames: 4, current: 0, held: false }
    }

    /// Hand over slot `i` with a frame of `wire` octets, of which it holds `data`.
    fn fill(r: &mut FrameRing, i: usize, bits: u32, mac: u16, data: &[u8], wire: u32, kind: u8) {
        // SAFETY: nothing else refers to the test's memory.
        let s = unsafe { r.map.slice_mut(i * SLOT, SLOT) };
        s[frame2::LEN..frame2::LEN + 4].copy_from_slice(&wire.to_ne_bytes());
        s[frame2::SNAPLEN..frame2::SNAPLEN + 4].copy_from_slice(&(data.len() as u32).to_ne_bytes());
        s[frame2::MAC..frame2::MAC + 2].copy_from_slice(&mac.to_ne_bytes());
        s[frame2::SLL_PKTTYPE] = kind;
        if let Some(room) = s.get_mut(usize::from(mac)..usize::from(mac) + data.len()) {
            room.copy_from_slice(data);
        }
        r.map.status(i * SLOT).store(status::USER | bits, Ordering::Release);
    }

    /// Threat model T-18: a copy is consumed with its own slot, whether the slot is delivered,
    /// skipped because this host sent the frame, or skipped because its header is unusable.
    #[test]
    #[cfg_attr(miri, ignore)] // a datagram socket pair
    fn a_skipped_slot_takes_its_copy_with_it() {
        let (kernel, socket) = UnixDatagram::pair().expect("a socket pair");
        let (mut r, mut q) = (ring(), Queue::new(true));
        let d = Delivery { restore_vlan: true, own_frames: false, timestamps: false };
        let copy = libc::TP_STATUS_COPY;
        fill(&mut r, 0, copy, 80, &[1; 100], 500, libc::PACKET_OUTGOING);
        fill(&mut r, 1, copy, 8, &[2; 100], 600, 0); // data inside the header
        fill(&mut r, 2, copy, 80, &[3; 100], 700, 0);
        fill(&mut r, 3, 0, 80, &[4; 60], 60, 0);
        for (octet, len) in [(1u8, 500), (2, 600), (3, 700)] {
            kernel.send(&vec![octet; len]).expect("queue a copy");
        }
        let f = r.next(d, socket.as_fd(), &mut q).expect("the third frame");
        assert_eq!((f.queued, f.len, f.original_len), (true, 700, 700));
        assert!(q.buf[f.start..f.start + f.len].iter().all(|&b| b == 3), "its own copy");
        let f = r.next(d, socket.as_fd(), &mut q).expect("the fourth frame, from its slot");
        assert_eq!((f.queued, f.len), (false, 60));
        assert!(r.next(d, socket.as_fd(), &mut q).is_none());
        assert!((0..4).all(|i| r.map.status(i * SLOT).load(Ordering::Acquire) == 0), "all returned");
    }
}
