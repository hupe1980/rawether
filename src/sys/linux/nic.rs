//! What the network interface says about itself: its address and its timestamping.

use std::io;
use std::mem::zeroed;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::{ifr_name, last_error};
use crate::hwtstamp;
use crate::packet::{MacAddr, TimestampInfo};

pub(super) fn hardware_address(fd: &OwnedFd, name: &str) -> io::Result<MacAddr> {
    // SAFETY: all-zero is a valid `ifreq`.
    let mut ifr: libc::ifreq = unsafe { zeroed() };
    ifr.ifr_name = ifr_name(name)?;
    // SAFETY: SIOCGIFHWADDR reads the name and writes the address into `ifr`, which is live.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFHWADDR as _, &raw mut ifr) } < 0 {
        return Err(last_error(&format!("SIOCGIFHWADDR {name}")));
    }
    // SAFETY: the kernel filled the `ifru_hwaddr` member of the union.
    let sa = unsafe { ifr.ifr_ifru.ifru_hwaddr };
    let mut mac = [0u8; 6];
    for (o, b) in mac.iter_mut().zip(sa.sa_data.iter()) {
        // `c_char` is `u8` on some targets and `i8` on others.
        #[allow(clippy::unnecessary_cast)]
        {
            *o = *b as u8;
        }
    }
    Ok(MacAddr(mac))
}

/// Have the NIC stamp received (`rx`) and/or transmitted (`tx`) frames without disturbing
/// anyone else, and say which of them it stamps. See [`hwtstamp`]: read first, never lower,
/// never write blind.
pub(super) fn hardware_timestamps(fd: &OwnedFd, name: &str, rx: bool, tx: bool) -> (bool, bool) {
    let Ok(current) = hwtstamp_ioctl(fd, name, libc::SIOCGHWTSTAMP, None) else { return (false, false) };
    let now = hwtstamp::candidates(current, rx, tx)
        .into_iter()
        .find_map(|want| hwtstamp_ioctl(fd, name, libc::SIOCSHWTSTAMP, Some(want)).ok())
        .unwrap_or(current);
    hwtstamp::effective(now, rx, tx)
}

/// What `name` can timestamp: `ETHTOOL_GET_TS_INFO` on a plain datagram socket, unprivileged.
pub(crate) fn timestamp_info(name: &str) -> io::Result<TimestampInfo> {
    /// `struct ethtool_ts_info` (`<linux/ethtool.h>`).
    #[repr(C)]
    struct EthtoolTsInfo {
        cmd: u32,
        so_timestamping: u32,
        phc_index: i32,
        tx_types: u32,
        tx_reserved: [u32; 3],
        rx_filters: u32,
        rx_reserved: [u32; 3],
    }
    const ETHTOOL_GET_TS_INFO: u32 = 0x41;
    let ifr_name = ifr_name(name)?;
    // SAFETY: plain system call.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(last_error("socket for ETHTOOL_GET_TS_INFO"));
    }
    // SAFETY: `raw` was just created and is owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut info = EthtoolTsInfo {
        cmd: ETHTOOL_GET_TS_INFO,
        so_timestamping: 0,
        phc_index: -1,
        tx_types: 0,
        tx_reserved: [0; 3],
        rx_filters: 0,
        rx_reserved: [0; 3],
    };
    // SAFETY: all-zero is a valid `ifreq`.
    let mut ifr: libc::ifreq = unsafe { zeroed() };
    ifr.ifr_name = ifr_name;
    ifr.ifr_ifru.ifru_data = (&raw mut info).cast();
    // SAFETY: SIOCETHTOOL reads `cmd` and writes the rest of `info` through `ifru_data`; both
    // live for the call, and `info` has the layout of `struct ethtool_ts_info`.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCETHTOOL as _, &raw mut ifr) } < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENODEV) {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("no interface named {name:?}")));
        }
        return Err(io::Error::new(e.kind(), format!("ETHTOOL_GET_TS_INFO on {name}: {e}")));
    }
    Ok(TimestampInfo::from_ethtool(info.so_timestamping, info.phc_index))
}

/// `SIOCGHWTSTAMP` (`set` = None) or `SIOCSHWTSTAMP`; returns the configuration the driver reports.
fn hwtstamp_ioctl(
    fd: &OwnedFd,
    name: &str,
    request: libc::c_ulong,
    set: Option<hwtstamp::Current>,
) -> io::Result<hwtstamp::Current> {
    let c = set.unwrap_or(hwtstamp::Current { flags: 0, tx_type: 0, rx_filter: 0 });
    let mut cfg = libc::hwtstamp_config { flags: c.flags, tx_type: c.tx_type, rx_filter: c.rx_filter };
    // SAFETY: all-zero is a valid `ifreq`.
    let mut ifr: libc::ifreq = unsafe { zeroed() };
    ifr.ifr_name = ifr_name(name)?;
    ifr.ifr_ifru.ifru_data = (&raw mut cfg).cast();
    // SAFETY: SIOC[GS]HWTSTAMP read and write `cfg` through `ifru_data`; both live for the call.
    if unsafe { libc::ioctl(fd.as_raw_fd(), request as _, &raw mut ifr) } < 0 {
        return Err(last_error("hardware timestamp configuration"));
    }
    Ok(hwtstamp::Current { flags: cfg.flags, tx_type: cfg.tx_type, rx_filter: cfg.rx_filter })
}
